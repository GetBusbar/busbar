// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{apply_mint_ttl_ceiling, MintPolicy, MintRequest, RoleCeiling};
use busbar_contract::records::ScopeRef;

const DAY: u64 = 86_400;

fn req<'a>(
    roles: &'a [String],
    scopes: Option<&'a [ScopeRef]>,
    ttl: u64,
    explicit: bool,
) -> MintRequest<'a> {
    MintRequest::new(roles, scopes, ttl, explicit, None)
}

/// A ceiling's grant fields: `list` under the grant field of the one grant every build reads.
fn carried(list: Vec<String>) -> std::collections::BTreeMap<String, Vec<String>> {
    std::collections::BTreeMap::from([(crate::plane_grants::grant::carried_grant_field(), list)])
}

fn role_policy(role: &str, ceiling: RoleCeiling, block_max_ttl: Option<u64>) -> MintPolicy {
    let mut ceilings = std::collections::BTreeMap::new();
    ceilings.insert(role.to_string(), ceiling);
    MintPolicy {
        self_mint: None,
        block_max_ttl_secs: block_max_ttl,
        block_binding_modes: None,
        ceilings,
    }
}

#[test]
fn mint_ceiling_of_named_pools_refuses_a_grant_of_another_kind() {
    let policy = role_policy(
        "app-admin",
        RoleCeiling {
            grants: carried(vec!["fast".to_string()]),
            ..Default::default()
        },
        None,
    );
    let roles = vec!["app-admin".to_string()];
    let pools = vec![ScopeRef::pool("fast")];
    let with_other = vec![
        ScopeRef::pool("fast"),
        ScopeRef {
            kind: "mcp_server".to_string(),
            value: "fast".to_string(),
        },
    ];
    let err = policy
        .check_mint(&req(&roles, Some(&with_other), DAY, true))
        .expect_err("another kind under a pool ceiling must be refused");
    assert!(err.contains("auth.policy.mint_ceilings"), "got: {err}");
    assert!(
        err.contains("'mcp_server'"),
        "the refused kind is named: {err}"
    );
    assert!(policy
        .check_mint(&req(&roles, Some(&pools), DAY, true))
        .is_ok());
    let unceilinged = vec!["someone-else".to_string()];
    assert!(policy
        .check_mint(&req(&unceilinged, Some(&with_other), DAY, true))
        .is_ok());
}

/// One grant grammar: the ceiling judges every scope by its own kind, so a value of another kind
/// that happens to share a capped value's text is still refused, and the old side flag is not what
/// refuses it (a request built without it is judged the same).
#[test]
fn mint_ceiling_judges_every_scope_by_its_kind() {
    let policy = role_policy(
        "app-admin",
        RoleCeiling {
            grants: carried(vec!["fast".to_string()]),
            ..Default::default()
        },
        None,
    );
    let roles = vec!["app-admin".to_string()];
    let agent = vec![ScopeRef {
        kind: "agent".to_string(),
        value: "fast".to_string(),
    }];
    let err = policy
        .check_mint(&MintRequest::new(&roles, Some(&agent), DAY, true, None))
        .expect_err("a kind the ceiling does not name is refused, whatever its value");
    assert!(err.contains("'agent'"), "got: {err}");
    assert!(
        err.contains("pool [fast]"),
        "the ceiling's caps are listed by kind: {err}"
    );

    let err = policy
        .check_mint(&MintRequest::new(&roles, None, DAY, true, None))
        .expect_err("every grant under a capped ceiling is an over-ask");
    assert!(err.contains("allowed_<root term>"), "got: {err}");

    let bad = vec![ScopeRef::pool("slow")];
    let err = policy
        .check_mint(&MintRequest::new(&roles, Some(&bad), DAY, true, None))
        .expect_err("a value outside the kind's cap is refused");
    assert!(
        err.contains("pool 'slow'"),
        "the kind and value are named: {err}"
    );
}

/// GRANT-SCOPE rule (b): `["*"]` alone is every item of the kind; `*` inside any other list matches
/// nothing, and a requested `*` (every item) passes only under the wildcard.
#[test]
fn mint_ceiling_wildcard_is_only_the_sole_member() {
    let roles = vec!["app-admin".to_string()];
    let any = vec![ScopeRef::pool("anything"), ScopeRef::pool("*")];
    let wildcard = role_policy(
        "app-admin",
        RoleCeiling {
            grants: carried(vec!["*".to_string()]),
            ..Default::default()
        },
        None,
    );
    assert!(wildcard
        .check_mint(&MintRequest::new(&roles, Some(&any), DAY, true, None))
        .is_ok());
    let other_kind = vec![ScopeRef {
        kind: "zed".to_string(),
        value: "z".to_string(),
    }];
    assert!(
        wildcard
            .check_mint(&MintRequest::new(
                &roles,
                Some(&other_kind),
                DAY,
                true,
                None
            ))
            .is_err(),
        "a wildcard of one kind is not a grant of another: an unstated kind is none"
    );

    let mixed = role_policy(
        "app-admin",
        RoleCeiling {
            grants: carried(vec!["*".to_string(), "a".to_string()]),
            ..Default::default()
        },
        None,
    );
    let star = vec![ScopeRef::pool("*")];
    assert!(
        mixed
            .check_mint(&MintRequest::new(&roles, Some(&star), DAY, true, None))
            .is_err(),
        "a mixed list never widens to every item"
    );
    let b = vec![ScopeRef::pool("b")];
    assert!(mixed
        .check_mint(&MintRequest::new(&roles, Some(&b), DAY, true, None))
        .is_err());
    let a = vec![ScopeRef::pool("a")];
    assert!(mixed
        .check_mint(&MintRequest::new(&roles, Some(&a), DAY, true, None))
        .is_ok());
}

#[test]
fn mint_ceiling_role_ttl_clamps_the_default() {
    let policy = role_policy(
        "app-admin",
        RoleCeiling {
            max_ttl_secs: Some(7 * DAY),
            ..Default::default()
        },
        Some(30 * DAY),
    );
    let roles = vec!["app-admin".to_string()];
    assert_eq!(
        policy.check_mint(&req(&roles, None, 90 * DAY, false)),
        Ok(7 * DAY),
        "the default is clamped to the tighter role ceiling"
    );
}

#[test]
fn mint_ceiling_role_ttl_refuses_explicit_over_ask() {
    let policy = role_policy(
        "app-admin",
        RoleCeiling {
            max_ttl_secs: Some(7 * DAY),
            ..Default::default()
        },
        None,
    );
    let roles = vec!["app-admin".to_string()];
    assert!(
        policy
            .check_mint(&req(&roles, None, 30 * DAY, true))
            .is_err(),
        "an explicit request beyond the role TTL ceiling must be refused"
    );
}

#[test]
fn mint_ceiling_role_pool_subset_is_enforced() {
    let policy = role_policy(
        "app-admin",
        RoleCeiling {
            grants: carried(vec!["growth".to_string(), "ops".to_string()]),
            ..Default::default()
        },
        None,
    );
    let roles = vec!["app-admin".to_string()];

    let ok = vec![ScopeRef::pool("growth")];
    assert!(policy
        .check_mint(&req(&roles, Some(&ok), DAY, true))
        .is_ok());

    let bad = vec![ScopeRef::pool("growth"), ScopeRef::pool("secret")];
    let err = policy
        .check_mint(&req(&roles, Some(&bad), DAY, true))
        .expect_err("a pool outside the ceiling must be refused");
    assert!(err.contains("secret"), "the offending pool is named: {err}");

    assert!(
        policy.check_mint(&req(&roles, None, DAY, true)).is_err(),
        "requesting ALL pools under a finite ceiling is an over-ask"
    );

    let none: Vec<ScopeRef> = Vec::new();
    assert!(policy
        .check_mint(&req(&roles, Some(&none), DAY, true))
        .is_ok());
}

#[test]
fn mint_ceiling_role_mode_membership_is_enforced() {
    let policy = role_policy(
        "app-admin",
        RoleCeiling {
            binding_modes: Some(vec!["time-bound".to_string()]),
            ..Default::default()
        },
        None,
    );
    let roles = vec!["app-admin".to_string()];

    let allowed = MintRequest {
        requested_mode: Some("time-bound"),
        ..req(&roles, None, DAY, true)
    };
    assert!(policy.check_mint(&allowed).is_ok());

    let refused = MintRequest {
        requested_mode: Some("user-bound"),
        ..req(&roles, None, DAY, true)
    };
    let err = policy
        .check_mint(&refused)
        .expect_err("a mode outside the role ceiling must be refused");
    assert!(
        err.contains("user-bound"),
        "the offending mode is named: {err}"
    );
}

#[test]
fn mint_ceiling_role_modes_cannot_widen_the_block_modes() {
    let mut policy = role_policy(
        "app-admin",
        RoleCeiling {
            binding_modes: Some(vec!["time-bound".to_string(), "user-bound".to_string()]),
            ..Default::default()
        },
        None,
    );
    policy.block_binding_modes = Some(vec!["user-bound".to_string()]);
    let roles = vec!["app-admin".to_string()];

    let widened = MintRequest {
        requested_mode: Some("time-bound"),
        ..req(&roles, None, DAY, true)
    };
    let err = policy
        .check_mint(&widened)
        .expect_err("a mode the block forbids is refused whatever the role allows");
    assert!(
        err.contains("time-bound"),
        "the offending mode is named: {err}"
    );

    let within = MintRequest {
        requested_mode: Some("user-bound"),
        ..req(&roles, None, DAY, true)
    };
    assert!(
        policy.check_mint(&within).is_ok(),
        "a mode both lists allow passes"
    );
}

#[test]
fn mint_ceiling_no_role_ceiling_falls_back_to_block() {
    let policy = MintPolicy {
        self_mint: None,
        block_max_ttl_secs: Some(14 * DAY),
        block_binding_modes: None,
        ceilings: std::collections::BTreeMap::new(),
    };
    let roles = vec!["some-unrelated-role".to_string()];

    assert_eq!(
        policy.check_mint(&req(&roles, None, 90 * DAY, false)),
        Ok(14 * DAY)
    );

    assert!(policy.check_mint(&req(&roles, None, DAY, true)).is_ok());

    assert_eq!(policy.check_mint(&req(&roles, None, DAY, true)), Ok(DAY));
}

#[test]
fn mint_ceiling_role_cannot_exceed_the_block_cap() {
    let policy = role_policy(
        "app-admin",
        RoleCeiling {
            max_ttl_secs: Some(30 * DAY),
            ..Default::default()
        },
        Some(7 * DAY),
    );
    let roles = vec!["app-admin".to_string()];
    assert_eq!(
        policy.check_mint(&req(&roles, None, 90 * DAY, false)),
        Ok(7 * DAY),
        "the block cap bounds even a looser role ceiling"
    );
}

#[test]
fn mint_ceiling_empty_policy_is_passthrough() {
    let policy = MintPolicy::default();
    let roles: Vec<String> = vec!["anyone".to_string()];
    assert_eq!(
        policy.check_mint(&req(&roles, None, 90 * DAY, true)),
        Ok(90 * DAY)
    );
}

#[test]
fn mint_ttl_ceiling_absent_is_a_passthrough() {
    assert_eq!(apply_mint_ttl_ceiling(86_400, true, None), Ok(86_400));
    assert_eq!(
        apply_mint_ttl_ceiling(90 * 86_400, false, None),
        Ok(90 * 86_400)
    );
}

#[test]
fn mint_ttl_ceiling_within_bound_is_unchanged() {
    let max = 7 * 86_400;
    assert_eq!(apply_mint_ttl_ceiling(max, true, Some(max)), Ok(max));
    assert_eq!(apply_mint_ttl_ceiling(3600, true, Some(max)), Ok(3600));
    assert_eq!(apply_mint_ttl_ceiling(3600, false, Some(max)), Ok(3600));
}

#[test]
fn mint_ttl_ceiling_refuses_explicit_over_ask() {
    let max = 7 * 86_400;
    let err = apply_mint_ttl_ceiling(30 * 86_400, true, Some(max))
        .expect_err("an explicit over-ask must be refused");
    assert!(err.contains("auth.policy.max_ttl"), "got: {err}");
    assert!(
        err.contains(&max.to_string()),
        "the ceiling is named: {err}"
    );
}

#[test]
fn mint_ttl_ceiling_clamps_over_long_default() {
    let max = 7 * 86_400;
    assert_eq!(
        apply_mint_ttl_ceiling(90 * 86_400, false, Some(max)),
        Ok(max),
        "the 90-day default is clamped to the 7-day policy ceiling"
    );
}
