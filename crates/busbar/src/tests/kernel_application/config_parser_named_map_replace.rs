// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_kernel::config::overlay::{apply_named_maps_to_deploy, OverlayDoc};
use busbar_kernel::config::DeployCfg;
use std::collections::BTreeMap;

fn deploy_with_a_base_provider() -> DeployCfg {
    // Read under the grammar a boot reads under: an overlay definition is parsed under the grammar
    // its deployment carries, and a deployment read without one refuses every definition.
    busbar_kernel::config::deploy_from_yaml_str(
        r#"
providers: {}
identity-providers:
  corp:
    module: test-idp-double
    max_admin_scope: read-only
    settings:
      issuer: "https://idp.example.com"
      client_id: "abc"
"#,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("base config parses")
}

fn overlay_with(section: &str, name: &str, def: serde_json::Value) -> OverlayDoc {
    OverlayDoc {
        named_maps: BTreeMap::from([(
            section.to_string(),
            BTreeMap::from([(name.to_string(), def)]),
        )]),
        ..OverlayDoc::default()
    }
}

#[test]
fn an_overlay_entry_replaces_the_same_named_base_entry_whole() {
    crate::dist_root_install::install();
    let mut deploy = deploy_with_a_base_provider();
    let doc = overlay_with(
        "identity-providers",
        "corp",
        serde_json::json!({
            "module": "test-idp-double",
            "max_admin_scope": "full",
            "settings": { "issuer": "https://other.example.com" }
        }),
    );
    apply_named_maps_to_deploy(&mut deploy, &doc).expect("the overlay applies");

    let corp = deploy.identity_providers.get("corp").expect("present");
    assert_eq!(corp.max_admin_scope.as_deref(), Some("full"));
    assert_eq!(
        serde_json::to_value(corp.settings.authoring(&busbar_kernel::seal::acquire()))
            .unwrap()
            .get("issuer")
            .and_then(|v| v.as_str()),
        Some("https://other.example.com")
    );
    assert!(
        serde_json::to_value(corp.settings.authoring(&busbar_kernel::seal::acquire()))
            .unwrap()
            .get("client_id")
            .is_none(),
        "a base field the overlay entry does not name must not leak in: {:?}",
        corp.settings
    );
}

#[test]
fn an_explicit_null_in_an_overlay_definition_is_delivered() {
    crate::dist_root_install::install();
    let mut deploy = deploy_with_a_base_provider();
    let doc = overlay_with(
        "identity-providers",
        "runtime-added",
        serde_json::json!({
            "module": "test-idp-double",
            "settings": { "issuer": "https://other.example.com", "audience": null }
        }),
    );
    apply_named_maps_to_deploy(&mut deploy, &doc).expect("the overlay applies");
    apply_named_maps_to_deploy(&mut deploy, &doc).expect("the overlay applies");

    let added = deploy
        .identity_providers
        .get("runtime-added")
        .expect("the runtime entry landed");
    assert_eq!(
        serde_json::to_value(added.settings.authoring(&busbar_kernel::seal::acquire()))
            .unwrap()
            .get("audience"),
        Some(&serde_json::Value::Null),
        "the explicit null is part of the definition: {:?}",
        added.settings
    );
}

#[test]
fn an_unparseable_overlay_definition_leaves_the_base_entry() {
    crate::dist_root_install::install();
    let mut deploy = deploy_with_a_base_provider();
    let doc = overlay_with(
        "identity-providers",
        "corp",
        serde_json::json!({ "module": "test-idp-double", "max_admin_scop": "full" }),
    );
    apply_named_maps_to_deploy(&mut deploy, &doc).expect("the overlay applies");

    let corp = deploy.identity_providers.get("corp").expect("present");
    assert_eq!(corp.max_admin_scope.as_deref(), Some("read-only"));
    assert_eq!(
        serde_json::to_value(corp.settings.authoring(&busbar_kernel::seal::acquire()))
            .unwrap()
            .get("client_id")
            .and_then(|v| v.as_str()),
        Some("abc")
    );
}

#[test]
fn replaying_the_overlay_is_idempotent() {
    crate::dist_root_install::install();
    let doc = overlay_with(
        "identity-providers",
        "corp",
        serde_json::json!({ "module": "test-idp-double", "settings": { "client_id": "rotated" } }),
    );
    let mut once = deploy_with_a_base_provider();
    apply_named_maps_to_deploy(&mut once, &doc).expect("the overlay applies");
    let mut twice = deploy_with_a_base_provider();
    apply_named_maps_to_deploy(&mut twice, &doc).expect("the overlay applies");
    apply_named_maps_to_deploy(&mut twice, &doc).expect("the overlay applies");
    assert_eq!(
        once.identity_providers.get("corp"),
        twice.identity_providers.get("corp")
    );
}

/// BUSBAR-3007: an overlay definition this binary cannot parse is logged with the code, its
/// section and its entry, and is not applied (the base entry stands).
#[test]
fn err_busbar_3007_an_unparseable_overlay_definition_logs_the_code() {
    #[derive(Clone, Default)]
    struct Logged(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    crate::dist_root_install::install();
    let mut deploy = deploy_with_a_base_provider();
    let doc = overlay_with(
        "identity-providers",
        "corp",
        serde_json::json!({ "module": "test-idp-double", "max_admin_scop": "full" }),
    );
    let logged = Logged::default();
    let writer = logged.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        apply_named_maps_to_deploy(&mut deploy, &doc).expect("the overlay applies");
    });
    let corp = deploy.identity_providers.get("corp").expect("present");
    assert_eq!(corp.max_admin_scope.as_deref(), Some("read-only"));
    let text = String::from_utf8_lossy(&logged.0.lock().unwrap()).into_owned();
    let banner = busbar_kernel::diagnostics::CONFIG_OVERLAY_PATCH_UNPARSABLE
        .banner()
        .to_string();
    let line = text
        .lines()
        .find(|line| line.contains(&banner))
        .unwrap_or_else(|| panic!("the skipped definition carries {banner}: {text}"));
    assert!(line.contains("section=\"identity-providers\""), "{line}");
    assert!(line.contains("entry=corp"), "{line}");
    assert!(line.contains("it is NOT applied"), "{line}");
}
