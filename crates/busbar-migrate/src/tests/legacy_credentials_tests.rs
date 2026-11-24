// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LEGACY-KEYFILE-MARKER r2 (adopted) §3 and §7: STEPS keeps a reached 1.5.5 jwt-bearer provider in
//! the documented 1.6 shape (`providers.<p>: {auth: jwt-bearer, api_key: <reference>}`) and records
//! the slot of core's implicit binding in the side table. Core reads no credential value.

use super::*;

fn yaml(text: &str) -> Value {
    busbar_contract::yaml::from_str(text).unwrap()
}

/// What the stand-in plane declaring the 1.5.5 names states: its routed entries sit under the 1.5.5
/// root `models` (test data, as the boot hands it in from that plane's `D_ADOPTS_ROOT`).
fn moves() -> crate::Moves {
    crate::Moves {
        reach: Some(crate::LegacyReach {
            term: "pools".to_owned(),
            kind: "pool".to_owned(),
            routed: vec![vec!["models".to_owned()]],
        }),
        ..crate::Moves::default()
    }
}

fn run(document: &str, catalog: &str) -> (Value, Vec<String>, Vec<Mark>) {
    let resolved = yaml(document);
    let mut after = resolved.clone();
    let mut report = Vec::new();
    let mut marks = Vec::new();
    bind_jwt_bearer(
        after.as_mapping_mut().unwrap(),
        &resolved,
        &yaml(catalog),
        &moves(),
        &mut report,
        &mut marks,
    )
    .unwrap();
    (after, report, marks)
}

const CATALOG: &str = "example:\n  auth: jwt-bearer\n  scope: catalog-scope\n  token_url: https://t\nexample-b:\n  protocol: alpha\n";

/// (a) catalog-inherited style, env path: the provider stays as written (its `api_key` and its
/// catalog style), no `auth.<p>-outbound` block is written, and the implicit binding's slot is marked.
#[test]
fn a_catalog_inherited_jwt_bearer_provider_is_bound_and_marked() {
    let document =
        "providers:\n  example:\n    api_key: {env: SA}\nmodels:\n  m:\n    provider: example\n";
    let (after, report, marks) = run(document, CATALOG);
    assert_eq!(
        after,
        yaml(document),
        "the documented 1.6 shape is the 1.5.5 provider as written"
    );
    assert!(after.get("auth").is_none(), "no binding block is written");
    assert_eq!(
        marks,
        [Mark {
            instance: vec!["auth".into(), "example-outbound".into()],
            pointer: "/credential".into(),
        }]
    );
    assert!(
        !busbar_contract::yaml::to_string(&after)
            .unwrap()
            .contains(MIGRATED),
        "the written text never carries the marker"
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].contains("api_key: {file: <path>}") && !report[0].contains("SA"),
        "{report:?}"
    );
}

/// (b) authored style with an inline-JSON env: still marked (no classification), provider kept.
#[test]
fn an_authored_jwt_bearer_provider_is_bound_whatever_its_value() {
    let document = "providers:\n  sa:\n    api_key: {env: SA_JSON}\n    auth: jwt-bearer\nmodels:\n  m:\n    provider: sa\n";
    let (after, _, marks) = run(document, "");
    let provider = after.get("providers").and_then(|p| p.get("sa")).unwrap();
    assert_eq!(
        provider.get("auth").and_then(Value::as_str),
        Some("jwt-bearer")
    );
    assert_eq!(
        provider
            .get("api_key")
            .and_then(|k| k.get("env"))
            .and_then(Value::as_str),
        Some("SA_JSON")
    );
    assert_eq!(after, yaml(document));
    assert_eq!(marks.len(), 1);
}

/// (c) forwarded keys stay on the provider as authored (the 1.6 provider keys `token_url`, `scope`,
/// `subject`); the catalog's stay in the catalog.
#[test]
fn forwarded_keys_stay_on_the_provider() {
    let document = "providers:\n  example:\n    api_key: {env: SA}\n    subject: me@x\nmodels:\n  m:\n    provider: example\n";
    let (after, _, _) = run(document, CATALOG);
    let provider = after
        .get("providers")
        .and_then(|p| p.get("example"))
        .unwrap();
    assert_eq!(
        provider.get("subject").and_then(Value::as_str),
        Some("me@x")
    );
    assert!(provider.get("scope").is_none() && provider.get("token_url").is_none());
    assert_eq!(after, yaml(document));
}

/// (d) other providers are untouched.
#[test]
fn other_providers_are_byte_identical() {
    let document = "providers:\n  example-b:\n    api_key: {env: K}\n  b:\n    api_key: {env: B}\n    auth: oauth-client-credentials\nmodels:\n  m:\n    provider: example-b\n";
    let (after, report, marks) = run(document, CATALOG);
    assert_eq!(after, yaml(document));
    assert!(report.is_empty() && marks.is_empty());
}

/// (e) an unreached jwt-bearer provider gets no binding, no mark, and one report line.
#[test]
fn an_unreached_jwt_bearer_provider_is_reported_not_bound() {
    let (after, report, marks) = run(
        "providers:\n  sa:\n    api_key: {env: UNSET}\n    auth: jwt-bearer\nmodels:\n  m:\n    provider: other\n",
        "",
    );
    assert!(after.get("auth").is_none());
    assert!(marks.is_empty());
    let provider = after.get("providers").and_then(|p| p.get("sa")).unwrap();
    assert!(provider.get("auth").is_none() && provider.get("api_key").is_none());
    assert!(
        report[0].contains("config.yaml.1.5.5") && !report[0].contains("UNSET"),
        "{report:?}"
    );
}

/// (i) a `$migrated` anywhere in the input is refused.
#[test]
fn a_marker_in_the_input_is_refused() {
    let refused = refuse_marker(&yaml(
        "store:\n  module: m\n  settings: {\"$migrated\": {legacy: [\"/x\"]}}\n",
    ))
    .unwrap_err();
    assert!(refused
        .to_string()
        .contains("`$migrated` is core migration vocabulary"));
    assert!(refuse_marker(&yaml("store: {module: m}\n")).is_ok());
}

/// The binding's instance name already taken by an authored auth instance is refused.
#[test]
fn a_taken_instance_name_is_refused() {
    let resolved = yaml(
        "identity-providers:\n  example-outbound: {module: x}\nproviders:\n  example:\n    api_key: {env: SA}\nmodels:\n  m:\n    provider: example\n",
    );
    let mut after = resolved.clone();
    let refused = bind_jwt_bearer(
        after.as_mapping_mut().unwrap(),
        &resolved,
        &yaml(CATALOG),
        &moves(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("identity-providers.example-outbound")
            && refused.to_string().contains("`example`"),
        "both names: {refused}"
    );
}
