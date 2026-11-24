// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The default distribution's admin API document (`[package.metadata.busbar.admin-openapi]` in
//! dist/default/Cargo.toml): the build embeds the committed `openapi.json`, `main` installs it into
//! the admin service, and `GET /api/v1/admin/openapi.json` serves exactly those bytes.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

/// The committed document this distribution publishes.
const COMMITTED: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json"));

#[test]
fn the_build_embeds_and_installs_the_committed_document() {
    const CHILD: &str = "BUSBAR_OPENAPI_INSTALL_TEST_CHILD";
    if std::env::var(CHILD).ok().as_deref() != Some("1") {
        let module = module_path!()
            .split_once("::")
            .expect("mounted product module")
            .1;
        let name = format!("{module}::the_build_embeds_and_installs_the_committed_document");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name.as_str(), "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .expect("isolated OpenAPI install fixture");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("running 1 test"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let gz = crate::ADMIN_OPENAPI_GZ
        .expect("the default distribution embeds its admin API document (build.rs)");
    assert!(!gz.is_empty());
    assert_ne!(
        busbar_core_admin::v1::json::openapi_document(),
        COMMITTED,
        "the isolated process must not already have the distribution document installed"
    );
    crate::install_admin_openapi();
    let served = busbar_core_admin::v1::json::openapi_document();
    assert!(
        served == COMMITTED,
        "the served document is the committed openapi.json byte for byte \
         ({} bytes served, {} committed)",
        served.len(),
        COMMITTED.len()
    );
    assert!(
        busbar_core_admin::install_openapi_document(gz),
        "after observing the wrapper's installation, repeated installation is idempotent"
    );
}

/// The committed document as a tree, read through the JSON facade (DEP-3).
fn committed() -> json::Value {
    json::parse_value(COMMITTED.as_bytes()).expect("the committed document parses")
}

/// Core's admin wire speaks the seven kinds only (RULES D.1, D.6): the effective-config document
/// carries each plane's configuration as that plane's own opaque section under `planes`, never a
/// core-typed `pools` or `models` member, and the document defines no pool or model view of its own.
#[test]
fn effective_config_in_the_committed_openapi_names_no_pools_or_models_member() {
    let doc = committed();
    let schemas = &doc["components"]["schemas"];
    let view = &schemas["EffectiveConfigView"];
    assert!(
        view["properties"].is_object(),
        "EffectiveConfigView has properties: {view:?}"
    );
    for member in ["pools", "models"] {
        assert!(
            view["properties"].get(member).is_none(),
            "EffectiveConfigView names a core `{member}` member: {view:?}"
        );
        assert!(
            !view["required"]
                .as_array()
                .is_some_and(|required| required.iter().any(|r| r.as_str() == Some(member))),
            "EffectiveConfigView requires a core `{member}` member: {view:?}"
        );
    }
    assert_eq!(
        view["properties"]["planes"]["type"].as_str(),
        Some("object"),
        "each configured plane's section rides `planes`, opaque to core: {view:?}"
    );
    for schema in ["PoolView", "PoolMemberView", "ModelView"] {
        assert!(
            schemas.get(schema).is_none(),
            "core-admin defines `{schema}`, a plane concept"
        );
    }
}

/// `POST /ledger/amend-rate-history` refuses a body without `effective_until` (an absent or null
/// end is a validation error in the handler), and `docs/admin-api.md` says all three of
/// `effective_from`, `effective_until` and `reason` are required. The committed document must say
/// the same, so a generated client sends the end of the window instead of discovering the refusal.
#[test]
fn amend_rate_history_request_requires_the_window_end_the_handler_requires() {
    let doc = committed();
    let schema = &doc["components"]["schemas"]["AmendRateHistoryReq"];
    let mut required: Vec<&str> = schema["required"]
        .as_array()
        .expect("the request schema lists its required members")
        .iter()
        .map(|name| name.as_str().expect("a required member name"))
        .collect();
    required.sort();
    assert_eq!(
        required,
        ["effective_from", "effective_until", "reason"],
        "the committed AmendRateHistoryReq must require exactly what the handler requires"
    );
    assert_eq!(
        schema["properties"]["effective_until"]["type"].as_str(),
        Some("integer"),
        "a required end is a non-null integer: the handler refuses null"
    );
}

#[test]
fn every_instance_route_declares_each_required_path_argument() {
    let doc = committed();
    for (path, names) in [
        ("/api/v1/admin/kinds/{kind}/instances", vec!["kind"]),
        (
            "/api/v1/admin/kinds/{kind}/instances/{id}",
            vec!["kind", "id"],
        ),
        (
            "/api/v1/admin/kinds/{kind}/instances/{id}/views/{view}",
            vec!["kind", "id", "view"],
        ),
    ] {
        let parameters = doc["paths"][path]["get"]["parameters"]
            .as_array()
            .expect("operation parameters");
        let declared: Vec<_> = parameters
            .iter()
            .filter(|p| p["in"].as_str() == Some("path"))
            .collect();
        assert_eq!(declared.len(), names.len(), "{path}");
        for name in names {
            let parameter = declared
                .iter()
                .find(|p| p["name"].as_str() == Some(name))
                .expect("declared path argument");
            assert_eq!(
                parameter["required"].as_bool(),
                Some(true),
                "{path}: {name}"
            );
            assert_eq!(parameter["schema"]["type"].as_str(), Some("string"));
        }
    }
}
