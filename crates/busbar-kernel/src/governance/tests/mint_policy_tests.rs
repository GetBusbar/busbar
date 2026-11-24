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

/// A ceiling's grant fields: `list` under the grant of the plane whose root term is `pools` (kind
/// `pool`, declared here as that plane's describe would).
fn carried(list: Vec<String>) -> std::collections::BTreeMap<String, Vec<String>> {
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    std::collections::BTreeMap::from([("allowed_pools".to_string(), list)])
}

fn role_policy(role: &str, ceiling: RoleCeiling, block_max_ttl: Option<u64>) -> MintPolicy {
    let mut ceilings = std::collections::BTreeMap::new();
    ceilings.insert(role.to_string(), ceiling);
    MintPolicy {
        self_mint: None,
        block_max_ttl_secs: block_max_ttl,
        block_binding_modes: None,
        ceilings,
        delegated: None,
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
    let pools = vec![ScopeRef::of("pool", "fast")];
    let with_other = vec![
        ScopeRef::of("pool", "fast"),
        ScopeRef {
            kind: "beta_server".to_string(),
            value: "fast".to_string(),
        },
    ];
    let err = policy
        .check_mint(&req(&roles, Some(&with_other), DAY, true))
        .expect_err("another kind under a pool ceiling must be refused");
    assert!(err.contains("auth.policy.mint_ceilings"), "got: {err}");
    assert!(
        err.contains("'beta_server'"),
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

    let bad = vec![ScopeRef::of("pool", "slow")];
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
    let any = vec![ScopeRef::of("pool", "anything"), ScopeRef::of("pool", "*")];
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
    let star = vec![ScopeRef::of("pool", "*")];
    assert!(
        mixed
            .check_mint(&MintRequest::new(&roles, Some(&star), DAY, true, None))
            .is_err(),
        "a mixed list never widens to every item"
    );
    let b = vec![ScopeRef::of("pool", "b")];
    assert!(mixed
        .check_mint(&MintRequest::new(&roles, Some(&b), DAY, true, None))
        .is_err());
    let a = vec![ScopeRef::of("pool", "a")];
    assert!(mixed
        .check_mint(&MintRequest::new(&roles, Some(&a), DAY, true, None))
        .is_ok());
}

/// One grant grammar in the mint ceiling (KR-I8): a ceiling caps a plane's kinds under that plane's
/// own grant field `allowed_<root term>`, as a role binding grants them, not only under
/// `allowed_pools`. The field grants every kind the plane declares; a kind it does not grant (the
/// pool kind here) is refused; an unknown ceiling key still fails the parse.
#[test]
fn mint_ceiling_caps_a_plane_grant_written_under_its_own_field() {
    crate::plane_grants::grant::declare_root_term("e05tools", ["e05_server", "e05_tool"]);
    let parsed: crate::config::AuthPolicyCfg = busbar_contract::yaml::from_str(
        "mint_ceilings:\n  app-admin:\n    allowed_e05tools: [docs]\n",
    )
    .expect("a mint ceiling takes a plane grant `allowed_<root term>`");
    let mut auth = crate::config::AuthCfg::default_none();
    auth.policy = parsed;
    let policy = MintPolicy::from_auth(Some(&auth));
    let roles = vec!["app-admin".to_string()];
    let scope = |kind: &str, value: &str| ScopeRef {
        kind: kind.to_string(),
        value: value.to_string(),
    };

    let granted = vec![scope("e05_server", "docs"), scope("e05_tool", "docs")];
    assert!(
        policy
            .check_mint(&req(&roles, Some(&granted), DAY, true))
            .is_ok(),
        "every kind the plane declares is capped by its one list"
    );
    let outside = vec![scope("e05_server", "billing")];
    let err = policy
        .check_mint(&req(&roles, Some(&outside), DAY, true))
        .expect_err("a value outside the plane grant's list is refused");
    assert!(err.contains("e05_server 'billing'"), "got: {err}");
    let pools = vec![ScopeRef::of("pool", "fast")];
    let err = policy
        .check_mint(&req(&roles, Some(&pools), DAY, true))
        .expect_err("a kind the ceiling does not grant is refused");
    assert!(err.contains("'pool'"), "got: {err}");

    let typo = busbar_contract::yaml::from_str::<crate::config::AuthPolicyCfg>(
        "mint_ceilings:\n  app-admin:\n    max_tll: 7d\n",
    )
    .expect_err("an unknown ceiling key still fails the parse");
    assert!(typo.to_string().contains("max_tll"), "got: {typo}");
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

    let ok = vec![ScopeRef::of("pool", "growth")];
    assert!(policy
        .check_mint(&req(&roles, Some(&ok), DAY, true))
        .is_ok());

    let bad = vec![
        ScopeRef::of("pool", "growth"),
        ScopeRef::of("pool", "secret"),
    ];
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
        delegated: None,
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

/// BYOK K3 (designer 2A-sec 15:44): the caller-credential grant (kind `caller_credential`, written
/// `allow_caller_credential`) is capped by a minter's ceiling only through that one field. A ceiling
/// that does not NAME it caps it at none: the ceiling stating no grant field at all (which caps no
/// plane grant) and a ceiling of plane grants alike. Under a ceiling naming it, only the listed sets
/// may be minted, `*` only under `["*"]`. A minter that holds no ceiling is not capped by one.
#[test]
fn a_delegated_minter_cannot_mint_the_grant_past_its_ceiling() {
    let roles = vec!["app-admin".to_string()];
    let caller = |set: &str| {
        vec![ScopeRef::of(
            crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND,
            set,
        )]
    };
    let named = |list: &[&str]| {
        std::collections::BTreeMap::from([(
            crate::config::auth::ALLOW_CALLER_CREDENTIAL.to_string(),
            list.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
        )])
    };
    let mint = |ceiling: RoleCeiling, set: &str| {
        role_policy("app-admin", ceiling, None).check_mint(&req(
            &roles,
            Some(&caller(set)),
            DAY,
            true,
        ))
    };

    let ttl_only = RoleCeiling {
        max_ttl_secs: Some(7 * DAY),
        ..Default::default()
    };
    assert!(
        mint(ttl_only, "byok").is_err(),
        "a ceiling stating no grant field caps the caller-credential grant at none"
    );
    assert!(
        mint(
            RoleCeiling {
                grants: carried(vec!["*".to_string()]),
                ..Default::default()
            },
            "byok"
        )
        .is_err(),
        "a ceiling of plane grants only does not name it"
    );
    let listed = || RoleCeiling {
        grants: named(&["byok"]),
        ..Default::default()
    };
    assert!(mint(listed(), "byok").is_ok(), "a set the ceiling names");
    assert!(mint(listed(), "other").is_err(), "a set it does not name");
    assert!(
        mint(listed(), "*").is_err(),
        "`*` only under a ceiling stating `[\"*\"]`"
    );
    let every = || RoleCeiling {
        grants: named(&["*"]),
        ..Default::default()
    };
    assert!(mint(every(), "*").is_ok());
    assert!(mint(every(), "byok").is_ok());
    let unceilinged = vec!["someone-else".to_string()];
    assert!(role_policy("app-admin", listed(), None)
        .check_mint(&req(&unceilinged, Some(&caller("other")), DAY, true))
        .is_ok());

    // The ceiling is written in configuration under the same one word.
    let parsed: crate::config::MintCeilingCfg =
        busbar_contract::yaml::from_str("allow_caller_credential: [byok]\n").unwrap_or_default();
    assert_eq!(
        parsed
            .plane_grants
            .get(crate::config::auth::ALLOW_CALLER_CREDENTIAL),
        Some(&vec!["byok".to_string()]),
        "a mint ceiling states `allow_caller_credential`"
    );
}
