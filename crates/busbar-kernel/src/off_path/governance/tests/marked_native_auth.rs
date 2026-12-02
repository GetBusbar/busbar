// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R16 (E02, security): the principal-continuity gate covers every admitted auth image, whatever
//! its arrival. A native auth image (compiled in or dropped in, not a plugin row) whose settings
//! schema declares a principal format demands a continuity receipt exactly as a plugin row does,
//! and boot without one is refused (`docs/operations/principal-transition.md`).

use std::sync::Arc;

use super::{guard_native, requirements_of, NativeAuthImage, DOMAIN_ANNOTATION, FORMAT_ANNOTATION};
use crate::config::{IdentityProviderCfg, IdentityProviders};

const MODULE: &str = "native-idp";
const ARCHIVE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// No plugin rows at all: the image below is native.
#[derive(Debug, Default)]
struct NoRows;

impl busbar_contract::plugin_rows::PluginRows for NoRows {
    fn resolve(&self, _: &str) -> Option<busbar_contract::plugin_rows::Row> {
        None
    }
    fn unresolved_reason(&self, _: &str) -> Option<busbar_contract::plugin_rows::Skipped> {
        None
    }
    fn loadable(&self) -> Vec<busbar_contract::plugin_rows::Row> {
        Vec::new()
    }
    fn linked(&self) -> Vec<busbar_contract::plugin_rows::Row> {
        Vec::new()
    }
    fn skipped(&self) -> Vec<busbar_contract::plugin_rows::Skipped> {
        Vec::new()
    }
    fn secret_refusal(&self, name: &str) -> String {
        format!("no secret '{name}'")
    }
    fn kind_refusal(&self, kind: &str, _: &str, name: &str) -> String {
        format!("no {kind} '{name}'")
    }
    fn secret_slots(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn into_any(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }
}

fn providers() -> IdentityProviders {
    let mut providers = IdentityProviders::default();
    providers.insert(
        "corp".into(),
        IdentityProviderCfg {
            module: MODULE.into(),
            max_admin_scope: None,
            token: None,
            browser_login: None,
            settings: Default::default(),
            insecure_transport: None,
            private_reach: None,
            provisioning: None,
            issued_kinds: None,
        },
    );
    providers
}

/// A dropped-in native image (bound to its archive) whose schema carries `annotation`.
fn image(annotation: Option<&str>) -> NativeAuthImage {
    let schema = match annotation {
        Some(format) => format!(
            r#"{{"type":"object","{FORMAT_ANNOTATION}":"{format}","{DOMAIN_ANNOTATION}":[{{"pointer":"/tenant","required":false}}]}}"#
        ),
        None => r#"{"type":"object"}"#.to_owned(),
    };
    NativeAuthImage {
        identity: MODULE.into(),
        alias: MODULE.into(),
        settings_schema: Some(schema),
        archive_sha256: Some(ARCHIVE.into()),
    }
}

#[tokio::test]
async fn a_marked_native_auth_image_demands_a_receipt() {
    let required = requirements_of(&providers(), &NoRows, &[image(Some("principal-v2"))])
        .expect("the admitted image's schema reads");
    assert_eq!(
        required.len(),
        1,
        "a marked native image yields a requirement"
    );
    assert_eq!(required[0].provider, "corp");
    assert_eq!(required[0].format, "principal-v2");
    assert_eq!(required[0].product_sha256, ARCHIVE);
    // Boot over a store holding no receipt is refused while the requirement stands.
    let core = crate::real_store::core().await;
    assert!(guard_native(core, &"d".repeat(64), &required)
        .await
        .is_err());
}

#[test]
fn an_unmarked_native_auth_image_demands_none() {
    let required = requirements_of(&providers(), &NoRows, &[image(None)])
        .expect("the admitted image's schema reads");
    assert!(required
        .iter()
        .all(|requirement| requirement.format.is_empty()));
}

#[test]
fn a_native_image_is_found_by_its_alias_too() {
    let mut aliased = image(Some("principal-v2"));
    aliased.identity = "native-idp-image".into();
    let required = requirements_of(&providers(), &NoRows, &[aliased]).unwrap();
    assert_eq!(required.len(), 1);
}
