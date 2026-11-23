// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use axum::http::Method;

#[test]
fn group_read_preserves_selected_policy_and_ordinary_limit_shape() {
    // The `tokens` limit key names the fixture plane's sum; a plane image declares it in production.
    busbar_kernel::governance::units::install_fixture_plane_units();
    let group: busbar_kernel::config::GroupCfg = busbar_contract::yaml::from_str("limits:\n  - {requests: 9, per: minute}\n  - {id: selected, upstream_resource: plane/shared, tokens: 7, per: minute, per_key: true, enforcement: process}\nchild_default:\n  limits:\n    - {id: child, upstream_resource: plane/shared, requests: 2, per: minute, per_key: true, enforcement: process}\n").unwrap();
    let value = serde_json::to_value(GroupView::from_cfg("team", &group)).unwrap();
    assert_eq!(
        value["limits"][0],
        serde_json::json!({"metric":"requests","amount":9,"per":"minute"})
    );
    assert_eq!(
        value["limits"][1],
        serde_json::json!({"id":"selected","upstream_resource":"plane/shared","metric":"tokens","amount":7,"per":"minute","per_key":true,"enforcement":"process"})
    );
    assert_eq!(value["child_default"][0]["id"], "child");
    assert_eq!(
        value["child_default"][0]["upstream_resource"],
        "plane/shared"
    );
}

#[test]
fn group_read_projects_on_exhaustion_finish_and_omits_the_default() {
    let group: busbar_kernel::config::GroupCfg = busbar_contract::yaml::from_str("limits:\n  - {budget: 5, per: day, on_exhaustion: finish}\n  - {budget: 9, per: month}\nchild_default:\n  limits:\n    - {budget: 2, per: day, on_exhaustion: finish}\n").unwrap();
    let value = serde_json::to_value(GroupView::from_cfg("team", &group)).unwrap();
    assert_eq!(
        value["limits"][0],
        serde_json::json!({"metric":"budget","amount":5,"per":"day","on_exhaustion":"finish"})
    );
    assert_eq!(
        value["limits"][1],
        serde_json::json!({"metric":"budget","amount":9,"per":"month"})
    );
    assert_eq!(value["child_default"][0]["on_exhaustion"], "finish");
}

#[test]
fn mount_constants_are_the_frozen_wire_literals() {
    assert_eq!(API_ROOT, "/api");
    assert_eq!(ADMIN_PREFIX, "/api/v1/admin");
    assert!(
        ADMIN_PREFIX.starts_with(API_ROOT),
        "the admin prefix hangs off the native-API root"
    );
}

#[test]
fn required_scope_matrix() {
    for path in [
        "/api/v1/admin/info",
        "/api/v1/admin/hooks",
        "/api/v1/admin/keys",
        "/api/v1/admin/config",
        "/api/v1/admin/audit",
    ] {
        assert_eq!(
            required_scope(&Method::GET, path),
            Scope::ReadOnly,
            "{path}"
        );
    }

    assert_eq!(
        required_scope(&Method::POST, "/api/v1/admin/config/validate"),
        Scope::ReadOnly
    );
    assert_eq!(
        required_scope(&Method::POST, "/api/v1/admin/plugins/inspect"),
        Scope::ReadOnly
    );

    for (method, path) in [
        (Method::POST, "/api/v1/admin/hooks"),
        (Method::DELETE, "/api/v1/admin/hooks/my-hook"),
        (Method::PATCH, "/api/v1/admin/hooks/my-hook/settings"),
        (Method::POST, "/api/v1/admin/keys"),
        (Method::DELETE, "/api/v1/admin/keys/vk_123"),
        (Method::POST, "/api/v1/admin/keys/vk_123/rotate"),
        (Method::POST, "/api/v1/admin/config/apply"),
        (Method::POST, "/api/v1/admin/groups"),
    ] {
        assert_eq!(
            required_scope(&method, path),
            Scope::Full,
            "{method} {path}"
        );
    }
    assert_eq!(
        required_scope(&Method::OPTIONS, "/api/v1/admin/hooks"),
        Scope::Full,
        "unknown methods fail closed"
    );
}

#[test]
fn scope_parse_drops_mint_and_hooks_register() {
    assert!(Scope::parse("mint").is_none());
    assert!(Scope::parse("hooks-register").is_none());
    assert!(Scope::parse("bogus").is_none());
    assert_eq!(Scope::parse("read-only"), Some(Scope::ReadOnly));
    assert_eq!(Scope::parse("full"), Some(Scope::Full));
    assert_eq!(Scope::ReadOnly.as_str(), "read-only");
    assert_eq!(Scope::Full.as_str(), "full");
}

#[test]
fn readonly_not_allow_full_full_allows_readonly() {
    assert!(!Scope::ReadOnly.allows(Scope::Full));
    assert!(Scope::ReadOnly.allows(Scope::ReadOnly));
    assert!(Scope::Full.allows(Scope::ReadOnly));
    assert!(Scope::Full.allows(Scope::Full));

    let capped = Grants::of(Scope::Full).capped_by(Scope::ReadOnly);
    assert!(capped.allows(Scope::ReadOnly));
    assert!(!capped.allows(Scope::Full));

    for a in Scope::ALL {
        for b in Scope::ALL {
            let union = Grants::of(a).with(b);
            for n in Scope::ALL {
                assert_eq!(
                    union.allows(n),
                    a.allows(n) || b.allows(n),
                    "Grants::of({a:?}).with({b:?}).allows({n:?})"
                );
            }
        }
    }
    assert_eq!(Scope::Full.meet(Scope::ReadOnly), Scope::ReadOnly);
    assert!(Scope::Full.dominates(Scope::ReadOnly));
    assert!(!Scope::ReadOnly.dominates(Scope::Full));
}

#[test]
fn admin_error_codes_and_statuses_are_frozen() {
    let cases = [
        (AdminError::not_found("key"), "not_found", 404u16),
        (AdminError::Unauthorized, "unauthorized", 401),
        (AdminError::MethodNotAllowed, "method_not_allowed", 405),
        (
            AdminError::Forbidden {
                needed: Scope::Full,
            },
            "forbidden",
            403,
        ),
        (AdminError::Validation("bad".into()), "invalid_request", 400),
        (
            AdminError::VersionConflict("stale".into()),
            "version_conflict",
            409,
        ),
        (AdminError::Conflict("state".into()), "conflict", 409),
        (AdminError::RateLimited, "rate_limited", 429),
        (AdminError::Internal, "internal", 500),
        (AdminError::Unavailable("busy".into()), "unavailable", 503),
        (
            AdminError::UnpricedClass {
                lane: "m".into(),
                class: Some("output".into()),
            },
            "unpriced_class",
            409,
        ),
    ];
    for (e, code, status) in cases {
        assert_eq!(e.code(), code, "frozen error code changed");
        assert_eq!(e.http_status(), status, "frozen error status changed");
    }
}

#[test]
fn usage_view_serializes_currency_from_const() {
    let view = UsageView {
        window: UsageWindow { start: 0, end: 1 },
        as_of: 0,
        currency: (),
        rate_card_version: None,
        total: UsageBreakdown::default(),
        by_member: Vec::new(),
        by_key: Vec::new(),
        by_key_truncated: false,
        others: None,
        observations: Vec::new(),
    };
    let v: serde_json::Value = serde_json::to_value(&view).expect("serialize UsageView");
    assert_eq!(
        v.get("currency").and_then(|c| c.as_str()),
        Some(USAGE_CURRENCY),
        "usage response must carry the currency field from the USAGE_CURRENCY const"
    );
    assert_eq!(USAGE_CURRENCY, "USD");

    let row = UsageBreakdown::default();
    let rv: serde_json::Value = serde_json::to_value(row).expect("serialize breakdown");
    assert!(
        rv.get("currency").is_none(),
        "the raw-split ledger breakdown must NOT carry a currency"
    );
}

#[test]
fn a_usage_rows_classes_serialize_keyed_by_class_each_count_and_cost() {
    let row = MemberUsageView {
        member: "probe".to_string(),
        upstream: "agents".to_string(),
        attributes: std::collections::BTreeMap::new(),
        usage: UsageBreakdown {
            requests: 1,
            spend_micros: 70_000,
            classes: std::collections::BTreeMap::from([(
                "bytes".to_string(),
                ClassUsage {
                    count: busbar_contract::Count::from(30u64),
                    cost: 60_000,
                },
            )]),
            ..Default::default()
        },
    };
    let v = serde_json::to_value(&row).expect("serialize");
    assert_eq!(
        v["classes"],
        serde_json::json!({"bytes": {"count": 30, "cost": 60_000}})
    );
    assert_eq!(v["spend_micros"], 70_000);
    assert_eq!(v["member"], "probe");
    assert!(
        v.get("model").is_none(),
        "a row names its member, not a model: {v}"
    );
    let bare = serde_json::to_value(UsageBreakdown::default()).expect("serialize");
    assert!(bare.get("classes").is_none(), "no classes, no key: {bare}");
}
