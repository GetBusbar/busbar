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

/// The document core-admin's generator writes in THIS distribution's process, after `main`'s
/// registrations (`dist_root_install::install`: the linked images' start-stage publication, so the
/// planes this image links are seated and declare their words, kinds and member-set tables; the OAuth
/// owner; the protocols). This is the document the committed `openapi.json` must be (O2 / C5): the
/// planes' words are theirs, so it cannot be generated where no plane is seated. Written as the
/// committed file is: pretty JSON (the generator's own writer) and a final newline.
#[cfg(feature = "openapi-schema")]
fn generated_document() -> String {
    crate::dist_root_install::install();
    format!("{:#}\n", busbar_openapi_gen::openapi_doc())
}

/// Flattens a JSON tree to `JSON-pointer -> leaf text`, keys visited in sorted order, so two trees
/// are equal exactly when they hold the same members whatever order their objects were written in.
/// Empty containers are leaves (`{}` / `[]`) so an emptied object is not mistaken for a missing one.
#[cfg(feature = "openapi-schema")]
fn flatten(
    value: &json::Value,
    pointer: String,
    out: &mut std::collections::BTreeMap<String, String>,
) {
    if let Some(members) = value.as_object() {
        if members.is_empty() {
            out.insert(pointer, "{}".to_string());
            return;
        }
        let mut sorted: Vec<(&str, &json::Value)> = members.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        for (key, member) in sorted {
            let escaped = key.replace('~', "~0").replace('/', "~1");
            flatten(member, format!("{pointer}/{escaped}"), out);
        }
    } else if let Some(items) = value.as_array() {
        if items.is_empty() {
            out.insert(pointer, "[]".to_string());
            return;
        }
        for (index, item) in items.iter().enumerate() {
            flatten(item, format!("{pointer}/{index}"), out);
        }
    } else {
        let text = json::to_string(value).unwrap_or_else(|_| "?".to_string());
        out.insert(pointer, text);
    }
}

/// The document as sorted `pointer -> leaf` pairs, read through the JSON facade (DEP-3).
#[cfg(feature = "openapi-schema")]
fn leaves(bytes: &[u8]) -> std::collections::BTreeMap<String, String> {
    let tree = json::parse_value(bytes).expect("the OpenAPI document parses");
    let mut out = std::collections::BTreeMap::new();
    flatten(&tree, String::new(), &mut out);
    out
}

/// The committed `openapi.json` is what the generator produces where this image's planes are seated
/// ([`generated_document`]), member for member (moved here from busbar-core-admin, whose test process
/// seats no plane: O2 / C5). On a mismatch the generated document is written to
/// `target/openapi.generated.json` (in a CI job also `ci-reports/junit/openapi.generated.json`, which
/// the CI keeps), the exact file to commit, and the failure lists what differs.
#[cfg(feature = "openapi-schema")]
#[test]
fn served_openapi_equals_committed_file() {
    const CHILD: &str = "BUSBAR_OPENAPI_DRIFT_CHILD";
    const WITNESS: &str = "the seated generator's document is the committed openapi.json";
    isolated!(CHILD, WITNESS);
    let generated = generated_document();
    let want = leaves(generated.as_bytes());
    let have = leaves(COMMITTED.as_bytes());
    if want != have {
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target")
            });
        let artifact = target.join("openapi.generated.json");
        let written = std::fs::create_dir_all(&target)
            .and_then(|()| std::fs::write(&artifact, &generated))
            .map(|()| artifact.display().to_string())
            .unwrap_or_else(|e| format!("(could not write {}: {e})", artifact.display()));
        // The CI keeps `ci-reports/junit/` of every test partition (when: always) and not `target/`:
        // the same document is also written there, so the loop that finds the drift yields the file to
        // commit. Outside a CI job (no `CI_PROJECT_DIR`) nothing more is written.
        let kept = std::env::var_os("CI_PROJECT_DIR")
            .map(|root| {
                let dir = std::path::Path::new(&root).join("ci-reports").join("junit");
                let file = dir.join("openapi.generated.json");
                std::fs::create_dir_all(&dir)
                    .and_then(|()| std::fs::write(&file, &generated))
                    .map(|()| format!(" and kept as the CI artifact {}", file.display()))
                    .unwrap_or_else(|e| format!(" (could not keep {}: {e})", file.display()))
            })
            .unwrap_or_default();
        let missing: Vec<&String> = want.keys().filter(|k| !have.contains_key(*k)).collect();
        let extra: Vec<&String> = have.keys().filter(|k| !want.contains_key(*k)).collect();
        let changed: Vec<&String> = want
            .iter()
            .filter(|(k, v)| have.get(*k).is_some_and(|h| h != *v))
            .map(|(k, _)| k)
            .collect();
        let show = |label: &str, items: &[&String]| {
            let mut text = format!("  {label}: {}\n", items.len());
            for item in items.iter().take(25) {
                text.push_str(&format!("    {item}\n"));
            }
            if items.len() > 25 {
                text.push_str(&format!("    ... and {} more\n", items.len() - 25));
            }
            text
        };
        panic!(
            "dist/default/openapi.json differs from the generator with this image's planes seated \
             (compared as parsed JSON, keys sorted).\n{}{}{}generated document written to {written}{kept}; \
             copy it over dist/default/openapi.json to fix (then edit the unreleased row's digest \
             as busbar-core-admin's api_revision test prints; ADMIN_API_REVISION does not move).",
            show("in the generated document but not the committed file", &missing),
            show("in the committed file but not the generated document", &extra),
            show("present in both with different values", &changed),
        );
    }
    println!("{WITNESS}");
}

/// Writes [`generated_document`] to the path in `BUSBAR_EMIT_OPENAPI` (CI's house OpenAPI artifact):
/// the distribution's document, generated where its planes are seated. Without the variable it only
/// checks the document is OpenAPI 3.1.
#[cfg(feature = "openapi-schema")]
#[test]
fn emit_openapi_artifact() {
    const CHILD: &str = "BUSBAR_OPENAPI_EMIT_CHILD";
    const WITNESS: &str = "the distribution's OpenAPI document was generated";
    isolated!(CHILD, WITNESS);
    let generated = generated_document();
    let doc = json::parse_value(generated.as_bytes()).expect("the generated document parses");
    assert!(
        doc["openapi"]
            .as_str()
            .unwrap_or_default()
            .starts_with("3.1"),
        "OpenAPI document must be 3.1"
    );
    if let Ok(path) = std::env::var("BUSBAR_EMIT_OPENAPI") {
        if let Some(dir) = std::path::Path::new(&path).parent() {
            std::fs::create_dir_all(dir)
                .unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
        }
        std::fs::write(&path, &generated).unwrap_or_else(|e| panic!("write {path}: {e}"));
    }
    println!("{WITNESS}");
}
