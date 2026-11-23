// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Declaration policy from the retired loader runner, at its production owner.

use super::*;

fn settings(value: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
    value.as_object().expect("settings object").clone()
}
struct DeclaredValue;
impl busbar_contract::secret::SecretResolve for DeclaredValue {
    fn resolve(&self, reference: &SecretRef) -> Result<Held, String> {
        Ok(Held::new(
            format!("resolved:{}", reference.describe()).into_bytes(),
        ))
    }
    fn resolve_string(&self, reference: &SecretRef) -> Result<HeldText, String> {
        Ok(HeldText::new(format!("resolved:{}", reference.describe())))
    }
}
fn resolver() -> DeclaredValue {
    DeclaredValue
}
fn scope() -> busbar_contract::config_time::ConfigScope {
    busbar_contract::config_time::ConfigScope::config_time()
}
#[test]
fn a_reference_at_a_declared_field_resolves_as_the_kernel_resolves_it() {
    let written = settings(serde_json::json!({
        "dsn": {"module":"PG_DSN", "settings":{}}, "replicas":[{"password":{"module":"R1", "settings":{}}}], "pool":4
    }));
    let out = resolve_settings(
        &crate::config::secret::test_settings(&written),
        &["dsn".into(), "replicas.*.password".into()],
        &[],
        "declaring-store",
        &resolver(),
        &scope(),
    )
    .expect("declared");
    let v = &crate::config::secret::test_resolved_value(&out);
    assert!(
        v["dsn"]
            .as_str()
            .is_some_and(|s| s.starts_with("resolved:")),
        "{v}"
    );
    assert!(
        v["replicas"][0]["password"]
            .as_str()
            .is_some_and(|s| s.starts_with("resolved:")),
        "{v}"
    );
    assert_eq!(v["pool"], serde_json::json!(4));
}
#[test]
fn a_reference_at_an_undeclared_field_is_refused_as_the_kernel_refuses_it() {
    let written = settings(serde_json::json!({"dsn":{"module":"PG_DSN", "settings":{}}}));
    let err = resolve_settings(
        &crate::config::secret::test_settings(&written),
        &[],
        &[],
        "silent-store",
        &resolver(),
        &scope(),
    )
    .expect_err("undeclared");
    assert!(
        err.contains("settings.dsn")
            && err.contains("silent-store")
            && err.contains("did not declare"),
        "{err}"
    );
}
#[test]
fn a_reference_capable_url_resolves_a_reference_and_passes_a_literal() {
    let written = settings(
        serde_json::json!({"url":{"module":"STORE_URL", "settings":{}},"password":{"module":"PW", "settings":{}}}),
    );
    let out = resolve_settings(
        &crate::config::secret::test_settings(&written),
        &["password".into()],
        &["url".into()],
        "referencing-store",
        &resolver(),
        &scope(),
    )
    .expect("resolves");
    let v = &crate::config::secret::test_resolved_value(&out);
    assert!(
        v["url"]
            .as_str()
            .is_some_and(|s| s.starts_with("resolved:")),
        "{v}"
    );
    let literal = settings(serde_json::json!({"url":"example-store://db:5432/busbar"}));
    let out = resolve_settings(
        &crate::config::secret::test_settings(&literal),
        &["password".into()],
        &["url".into()],
        "referencing-store",
        &resolver(),
        &scope(),
    )
    .expect("as written");
    assert_eq!(
        (&crate::config::secret::test_resolved_value(&out))["url"],
        serde_json::json!("example-store://db:5432/busbar")
    );
}
