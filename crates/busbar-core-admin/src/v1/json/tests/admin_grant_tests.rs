// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API r5 section 2 (MR2): the mint of an admin key, `GET /whoami`, and `x-busbar-verb`.

use crate::admin_codec::verbs::name_at;
use crate::verb::{admin_rows, VerbScope};
use busbar_contract::auth::Principal;
use busbar_contract::authz::{Grants, Scope};
use busbar_kernel::auth::{admin_door_admits, AdminDoor, VerbAllowList};

/// The admin grant a mint body asks for, read as `create_key` reads it: the plane grants lifted (the
/// member sets of a plane whose root term is `pools`, kind `pool`, among them), the rest the request.
fn mint(body: &str) -> Result<Option<busbar_contract::records::AdminGrant>, String> {
    busbar_kernel::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let body: serde_json::Value = serde_json::from_str(body).expect("a JSON body");
    let (rest, plane) = crate::keys::lift_plane_grants(body).expect("a well-formed grant");
    let req: crate::keys::CreateKeyReq = serde_json::from_value(rest).expect("a well-formed body");
    req.admin_grant(plane.as_ref().is_some_and(|p| !p.is_empty()))
}

#[test]
fn admin_mint_refuses_mixed_grants() {
    for mixed in [
        r#"{"name":"c","admin":{"scope":"full"},"group":"g"}"#,
        r#"{"name":"c","admin":{"scope":"full"},"allowed_pools":["fast"]}"#,
        r#"{"name":"c","admin":{"scope":"full"},"audience":"https://x"}"#,
        r#"{"name":"c","admin":{"scope":"full"},"issue":["planted-kind"]}"#,
    ] {
        assert!(mint(mixed).is_err(), "{mixed} must be refused");
    }
    assert!(
        mint(r#"{"name":"c","admin":{"scope":"admin"}}"#).is_err(),
        "unknown scope"
    );
    assert!(
        mint(r#"{"name":"c","admin":{"scope":"full","verbs":["not_a_verb"]}}"#).is_err(),
        "a verb outside the closed table"
    );
    let ok = mint(
        r#"{"name":"c","admin":{"scope":"read-only","verbs":["get_keys"]},"allowed_pools":[]}"#,
    )
    .expect("a pure admin grant")
    .expect("a grant");
    assert_eq!(ok.scope, "read-only");
    assert_eq!(ok.verbs, vec!["get_keys".to_string()]);
    assert_eq!(
        mint(r#"{"name":"c"}"#),
        Ok(None),
        "no admin member is a data key"
    );
}

#[test]
fn metrics_named_mint_preserves_scope_and_closed_vocabulary() {
    for verbs in [
        vec!["get_metrics"],
        vec!["get_metrics_hooks"],
        vec!["get_metrics", "get_metrics_hooks"],
    ] {
        let body = busbar_contract::json::to_string(&busbar_contract::json::json!({
            "name": "metrics-reader", "admin": { "scope": "read-only", "verbs": verbs }
        }))
        .unwrap();
        let grant = mint(&body)
            .expect("the signed metrics operation is grantable")
            .unwrap();
        assert_eq!(grant.scope, "read-only");
        assert_eq!(grant.verbs, verbs);
    }
    for row in crate::verb::TABLE.iter().filter(|row| {
        row.class == crate::verb::Class::Named
            && !matches!(
                row.verb,
                crate::verb::KernelVerb::GetMetrics | crate::verb::KernelVerb::GetMetricsHooks
            )
    }) {
        let body = busbar_contract::json::to_string(&busbar_contract::json::json!({
            "name": "not-admin", "admin": { "scope": "full", "verbs": [row.name] }
        }))
        .unwrap();
        assert!(mint(&body).is_err(), "{} is not an admin grant", row.name);
    }
}

#[test]
fn whoami_matches_gate() {
    crate::ensure_seam();
    let principal = || Principal::from_id("key:vk_x");
    let named = |verbs: &[&str], rungs: Grants| {
        let named: std::collections::BTreeSet<String> =
            verbs.iter().map(|v| v.to_string()).collect();
        let reach = verbs
            .iter()
            .filter_map(|v| crate::admin_codec::verbs::named_rung(v))
            .fold(rungs, Grants::with);
        AdminDoor::Listed(principal(), reach, VerbAllowList { rungs, named })
    };
    let doors = [
        AdminDoor::Denied,
        AdminDoor::Identified(principal(), Grants::of(Scope::Full)),
        AdminDoor::Identified(principal(), Grants::of(Scope::ReadOnly)),
        AdminDoor::Identified(principal(), Grants::default()),
        named(&["get_keys", "post_keys"], Grants::default()),
        named(&["post_config_apply"], Grants::of(Scope::ReadOnly)),
    ];
    for door in &doors {
        for row in admin_rows() {
            let path = row
                .path
                .split('/')
                .map(|s| if s.starts_with('{') { "x" } else { s })
                .collect::<Vec<_>>()
                .join("/");
            assert_eq!(
                name_at(row.method, &path),
                Some(row.name),
                "{} {path}",
                row.method
            );
            let needed = match row.scope {
                VerbScope::ReadOnly => Scope::ReadOnly,
                VerbScope::Full => Scope::Full,
            };
            assert_eq!(
                super::whoami::door_admits_verb(door, row.name, needed),
                admin_door_admits(door, row.method, &path),
                "{door:?} disagrees with the gate on {} {path}",
                row.name
            );
        }
    }
}

#[cfg(feature = "openapi-schema")]
#[test]
fn openapi_every_op_has_verb() {
    let doc = busbar_openapi_gen::openapi_doc();
    let paths = doc["paths"].as_object().expect("paths");
    for (path, methods) in paths {
        for (method, op) in methods.as_object().expect("methods") {
            if !op.is_object() || op.get("x-busbar-required-scope").is_none() {
                continue;
            }
            let verb = op["x-busbar-verb"].as_str().unwrap_or_else(|| {
                panic!("{method} {path} carries x-busbar-required-scope but no x-busbar-verb")
            });
            assert_eq!(
                name_at(&method.to_uppercase(), path),
                Some(verb),
                "{method} {path}: the verb is the table row's name"
            );
        }
    }
}
