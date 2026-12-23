// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Who a request is metered under, what a ticket stands on, how often a run is billed, and the methods core states.

use super::*;

fn grant(names: &[&str]) -> Grants {
    let names = names.iter().map(|n| (*n).to_owned()).collect();
    Grants::stated([("allowed_pools", names)])
}

fn roles(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

#[test]
fn a_named_roles_principal_is_never_metered_under_the_star_bindings_group() {
    let row = |role: &str, names: &[&str]| ("okta".to_owned(), role.to_owned(), grant(names));
    let bindings = [row("eng", &["*"]), row("ops", &["b"]), row("*", &["cheap"])];
    let group = |role: &str, name: &str| ("okta".to_owned(), role.to_owned(), name.to_owned());
    let groups = [group("*", "trial"), group("ops", "ops-group")];
    let of = |held: &[&str]| bound_group((&bindings, &groups), "okta", &roles(held));
    assert_eq!(of(&["eng"]), None, "its binding states no group: unlimited");
    assert_eq!(of(&["eng", "ops"]), Some("ops-group"), "the first stated");
    assert_eq!(of(&[]), Some("trial"), "a roleless principal is `*`'s");
    assert_eq!(of(&["unbound"]), None, "no binding grants it");
}

#[test]
fn one_granting_binding_is_lent_and_several_are_their_union() {
    let row = |role: &str, names: &[&str]| ("okta".to_owned(), role.to_owned(), grant(names));
    let bindings = [row("a", &["x", "y"]), row("b", &["y", "z"])];
    let one = granted(&bindings, "okta", &roles(&["a"])).expect("granted");
    assert!(matches!(one, Cow::Borrowed(_)));
    let both = granted(&bindings, "okta", &roles(&["a", "b"])).expect("granted");
    let names = vec!["x".to_owned(), "y".to_owned(), "z".to_owned()];
    assert_eq!(both.listed(), [("pools".to_owned(), names)]);
}

#[test]
fn a_run_restated_after_it_expired_is_still_claimed() {
    let book = WorkBook::default();
    let claimed = book.open(Some("alice"), None, None, "t").expect("open");
    let unclaimed = book.open(Some("alice"), None, None, "t").expect("open");
    let claim = |run: &str| book.claim_run_usage(run, Some("alice"));
    assert!(matches!(claim(&claimed), RunClaim::Claimed(_)));
    for run in crate::lock_of(&book.runs).values_mut() {
        run.expires_at_s = 0;
    }
    assert!(matches!(claim(&claimed), RunClaim::AlreadyClaimed));
    assert!(matches!(claim(&unclaimed), RunClaim::Expired));

    // Once the book lets them go, neither passes for a run it never held.
    let (mut runs, mut held) = (crate::lock_of(&book.runs), crate::lock_of(&book.held));
    book.reclaim(&mut runs, &mut held, crate::authn::now_s());
    assert!(runs.is_empty());
    drop((runs, held));
    assert!(matches!(claim(&claimed), RunClaim::AlreadyClaimed));
    assert!(matches!(claim(&unclaimed), RunClaim::AlreadyClaimed));
}

#[test]
fn a_finished_run_leaves_its_subjects_share_at_once() {
    let book = WorkBook::default();
    let first = book.open(Some("alice"), None, None, "t").expect("open");
    for _ in 1..WorkBook::MAX_PER_SUBJECT {
        assert!(book.open(Some("alice"), None, None, "t").is_some());
    }
    assert!(book.open(Some("alice"), None, None, "over").is_none());
    assert!(book.settle(&first, Some("alice")));
    assert!(matches!(
        book.claim_run_usage(&first, Some("alice")),
        RunClaim::Claimed(_)
    ));
    assert!(book.open(Some("alice"), None, None, "t").is_some());
    assert!(book.open(Some("alice"), None, None, "over").is_none());
}

#[test]
fn a_ticket_stands_on_who_and_on_the_key_it_was_issued_to() {
    let rt = busbar_host::rt::current_thread().expect("rt");
    let serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
    let route = Route {
        id: 1,
        ..Route::default()
    };
    let signer = crate::tokens::Signer::of_secret(&[7; 32]).expect("signer");
    let node = Node::default().signing(signer);
    let (key, _) = node
        .keys()
        .mint(crate::authn::Mint::default())
        .expect("mints");
    let issue = |subject: &str, provider: Option<&str>, key: Option<&str>| {
        let spec = crate::authn::TicketSpec {
            subject: subject.to_owned(),
            provider: provider.map(str::to_owned),
            grants: grant(&["a"]),
            group: None,
            key: key.map(str::to_owned),
            plane: "pools".into(),
            resource: "pools:a".into(),
            record: Vec::new(),
            once: false,
            ttl_s: 60,
        };
        node.keys().issue_ticket(spec).expect("issued").0
    };
    let redeemed = |token: &str| {
        let (mut ticket, mut minted) = (None, None);
        let at = Some((&serving, &route));
        let who = node.recover_bearer(token, at, "/v1/x", None, &mut ticket, &mut minted);
        match rt.block_on(who).expect("judged") {
            Some(Principal::Identity { provider, .. }) => Some(provider),
            _ => None,
        }
    };
    let alice = issue("alice", Some("okta"), Some("4:okta:alice"));
    assert_eq!(redeemed(&alice).as_deref(), Some("okta"));
    let of_key = issue(&key.id, None, Some(&key.id));
    assert_eq!(redeemed(&of_key).as_deref(), Some(""), "no provider's");
    node.keys().revoke(&key.id).expect("revokes");
    assert_eq!(redeemed(&of_key), None, "its key no longer stands");
}

#[test]
fn a_path_ticket_reaches_its_path_and_what_is_below_it() {
    let serving = fix1_serving_tests::serving(crate::snapshot::Member::default());
    let keys = Keys::default();
    let permits = |resource: &str, path: &str| {
        let spec = crate::authn::TicketSpec {
            subject: "alice".into(),
            provider: None,
            grants: grant(&["a"]),
            group: None,
            key: None,
            plane: "pools".into(),
            resource: resource.into(),
            record: Vec::new(),
            once: false,
            ttl_s: 60,
        };
        let token = keys.issue_ticket(spec).expect("issued").0;
        keys.take_ticket_for(&token, |t| ticket_permits(t, &serving, path))
            .is_some()
    };
    assert!(permits("path:/v1", "/v1") && permits("path:/v1", "/v1/x"));
    assert!(!permits("path:/v1", "/v1-admin"));
    assert!(!permits("path:", "/v1") && !permits("path:", ""));
}

#[test]
fn allow_states_every_method_a_route_may_hold() {
    use busbar_plugin_sdk::codes::route::{METHOD_ANY, METHOD_OPTIONS};
    assert_eq!(allow_value(METHOD_OPTIONS), "OPTIONS");
    assert_eq!(
        allow_value(METHOD_ANY),
        "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, CONNECT, TRACE"
    );
}
