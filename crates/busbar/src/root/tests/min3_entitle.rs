// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ENTITLE judges a grant the way request admission does (ONE-PATH step 3, ARCH-DECISIONS 7): deny
//! by default, and a grant the data path admits is the grant ENTITLE answers yes to. Core declares no
//! kind of its own: each test declares `pool` as the plane whose root term is `pools` would (its
//! describe's `D_CHECKED_KIND`), so these run without a plane image loaded.

use std::time::Instant;

use busbar_contract::records::ScopeRef;
use busbar_kernel::plane_grants::grant::approves;
use busbar_plugin_abi::host_side::caller::CallStack;
use busbar_plugin_abi::records::{Reply, Writer};
use busbar_plugin_abi::types::KindCode;

use super::*;

const SUBJECT: &str = "vk_entitle";

fn plane() -> Caller<'static> {
    Caller {
        plugin: "fixture",
        kind: KindCode::Plane,
        name: "plane",
        instance: 1,
        slot: 0,
        chain: 0,
        deadline: Instant::now(),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: Default::default(),
    }
}

/// Identity records naming `subject`.
fn identity(subject: &str) -> Reply {
    let mut records = Reply::new();
    records.put_text(tag::ID_SUBJECT, subject).unwrap();
    records
}

/// A registry holding `key` under [`SUBJECT`], and nothing else.
fn grants_of(key: VirtualKey) -> CoreGrants {
    busbar_kernel::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let key = Arc::new(VirtualKey {
        id: SUBJECT.to_owned(),
        ..key
    });
    CoreGrants::new(
        Arc::new(move |asked: &Arc<VirtualKey>, _now: u64| {
            (asked.id == key.id).then(|| Arc::clone(&key))
        }),
        || 0,
    )
}

fn scoped(scopes: &[(&str, &str)]) -> VirtualKey {
    VirtualKey {
        allowed_scopes: Some(
            scopes
                .iter()
                .map(|(kind, value)| ScopeRef {
                    kind: (*kind).to_owned(),
                    value: (*value).to_owned(),
                })
                .collect(),
        ),
        ..VirtualKey::default()
    }
}

fn entitled(key: VirtualKey, grant: &str) -> bool {
    grants_of(key).check(&plane(), identity(SUBJECT).as_bytes(), grant)
}

#[test]
fn a_key_stating_no_grant_list_is_entitled_to_nothing() {
    let key = VirtualKey {
        allowed_scopes: None,
        ..VirtualKey::default()
    };
    assert!(
        !entitled(key, "pool:gpt-x"),
        "key access is deny by default: a key with no grant list reaches nothing"
    );
}

#[test]
fn a_sole_star_entitles_every_item_of_its_kind_and_no_other_kind() {
    assert!(entitled(scoped(&[("pool", "*")]), "pool:gpt-x"));
    assert!(!entitled(scoped(&[("stream", "*")]), "pool:gpt-x"));
}

#[test]
fn a_star_beside_names_entitles_nothing_of_its_kind() {
    let mixed = [("pool", "*"), ("pool", "gpt-x")];
    assert!(!entitled(scoped(&mixed), "pool:gpt-x"));
    assert!(!entitled(scoped(&mixed), "pool:gpt-y"));
}

#[test]
fn a_listed_item_is_entitled_and_another_is_not() {
    assert!(entitled(scoped(&[("pool", "gpt-x")]), "pool:gpt-x"));
    assert!(!entitled(scoped(&[("pool", "gpt-x")]), "pool:gpt-y"));
    assert!(!entitled(scoped(&[]), "pool:gpt-x"));
}

#[test]
fn entitle_answers_what_request_admission_admits() {
    let keys = [
        None,
        Some(vec![]),
        Some(vec![("pool", "gpt-x")]),
        Some(vec![("pool", "*")]),
        Some(vec![("pool", "*"), ("pool", "gpt-x")]),
        Some(vec![("stream", "gpt-x")]),
    ];
    for stated in keys {
        let key = match &stated {
            None => VirtualKey::default(),
            Some(scopes) => scoped(scopes),
        };
        for item in ["gpt-x", "gpt-y", "*"] {
            let admitted = approves(&key, Some("pool"), item);
            assert_eq!(
                entitled(key.clone(), &format!("pool:{item}")),
                admitted,
                "ENTITLE pool:{item} for {stated:?} disagrees with admission ({admitted})"
            );
        }
    }
}

#[test]
fn no_principal_an_admin_key_or_a_malformed_question_is_entitled() {
    let open = || scoped(&[("pool", "*")]);
    let grants = grants_of(open());
    assert!(!grants.check(&plane(), identity("vk_nobody").as_bytes(), "pool:gpt-x"));
    assert!(!grants.check(&plane(), &[], "pool:gpt-x"));
    assert!(!grants.check(
        &plane(),
        identity(busbar_kernel::auth::native_chain::ANONYMOUS).as_bytes(),
        "pool:gpt-x"
    ));
    assert!(!entitled(open(), "pool"));
    assert!(!entitled(open(), "pool:"));
    assert!(!entitled(open(), ":gpt-x"));
    assert!(!entitled(open(), "no-plane-declares-this:gpt-x"));
    let admin = VirtualKey {
        admin: Some(busbar_contract::records::AdminGrant {
            scope: "full".to_owned(),
            verbs: Vec::new(),
        }),
        ..open()
    };
    assert!(!entitled(admin, "pool:gpt-x"));
}

/// The seat's services as the boot builds them (`plane_services`), with nothing of ENTITLE's own.
fn seat_services() -> Services {
    super::super::plane_services(
        &busbar_kernel::plane_driver::port_observations::ObsCustody::new(Arc::new(
            busbar_kernel::store::now_ms,
        )),
        Arc::new(super::super::ClosedTickets),
        None,
        None,
        None,
        None,
    )
}

#[test]
fn the_seat_answers_entitle_from_the_standing_re_check_it_is_given() {
    busbar_kernel::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let key = Arc::new(VirtualKey {
        id: SUBJECT.to_owned(),
        ..scoped(&[("pool", "gpt-x")])
    });
    let standing: Standing = Arc::new(move |asked: &Arc<VirtualKey>, _now: u64| {
        (asked.id == key.id).then(|| Arc::clone(&key))
    });

    let services = install(seat_services(), Some(standing));

    let entitlements = services
        .entitlements
        .as_ref()
        .expect("a seat with a standing re-check has ENTITLE");
    let asked = identity(SUBJECT);
    assert!(entitlements.check(&plane(), asked.as_bytes(), "pool:gpt-x"));
    assert!(!entitlements.check(&plane(), asked.as_bytes(), "pool:gpt-y"));
    assert!(!entitlements.check(&plane(), identity("vk_nobody").as_bytes(), "pool:gpt-x"));
    // The rest of the seat is the boot's, unchanged.
    assert!(services.judge.is_some());
    assert!(services.tickets.is_some());
    assert!(services.observations.is_some());
    assert!(services.signer.is_none());
    assert!(services.media.is_none());
}

#[test]
fn a_seat_without_a_standing_re_check_has_no_entitle() {
    let services = install(seat_services(), None);

    assert!(
        services.entitlements.is_none(),
        "no grant source: ENTITLE keeps its fail-closed answer"
    );
    assert!(services.judge.is_some());
    assert!(services.tickets.is_some());
}

// ROLEBIND-ENTITLE (NEEDS 775): a principal granted only through a role binding is ENTITLEd exactly as
// request admission admits it. The admitted key below is made by admission's own code
// (`governance::synthesize_bound_key`, what `native_data::governed_key` calls for a verified identity), and
// ENTITLE re-resolves it through the serving generation's standing re-check over the same role bindings.

const PROVIDER: &str = "oidc";
const PERSON: &str = "alice";

/// A role binding granting `sets` of the member sets under the plane whose root term is `pools` (kind
/// `pool`, declared here as that plane's describe would), beside the `plane` grants as written.
fn role_binding(
    sets: Option<&[&str]>,
    plane: &[(&str, &[&str])],
) -> busbar_kernel::config::RoleBindingCfg {
    busbar_kernel::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let sets = sets.map(|names| ("allowed_pools", names));
    busbar_kernel::config::RoleBindingCfg {
        plane_grants: sets
            .iter()
            .chain(plane.iter())
            .map(|(field, names)| {
                (
                    (*field).to_owned(),
                    names.iter().map(|n| (*n).to_owned()).collect(),
                )
            })
            .collect(),
        ..busbar_kernel::config::RoleBindingCfg::default()
    }
}

/// `role_bindings.<provider>.<role>: <binding>`.
fn bindings_of(
    provider: &str,
    role: &str,
    binding: busbar_kernel::config::RoleBindingCfg,
) -> busbar_kernel::config::RoleBindings {
    let mut roles = std::collections::BTreeMap::new();
    roles.insert(role.to_owned(), binding);
    let mut bindings = busbar_kernel::config::RoleBindings::new();
    bindings.insert(provider.to_owned(), roles);
    bindings
}

/// The key request admission admits `person` as, verified by `provider` asserting `roles`; `None` when no role
/// binding grants it one (admission then refuses it).
fn admitted_as(
    bindings: &busbar_kernel::config::RoleBindings,
    provider: &str,
    person: &str,
    roles: &[&str],
) -> Option<Arc<VirtualKey>> {
    busbar_kernel::governance::synthesize_bound_key(
        provider,
        &busbar_kernel::auth::Principal {
            id: person.to_owned(),
            name: None,
            roles: roles.iter().map(|r| (*r).to_owned()).collect(),
            ttl_secs: None,
        },
        bindings,
    )
}

/// ENTITLE over the serving generation's standing re-check of `bindings` (no key registry).
fn bound_grants(bindings: &busbar_kernel::config::RoleBindings) -> CoreGrants {
    CoreGrants::new(
        busbar_kernel::plane_driver::policy_standing(None, bindings.clone()),
        || 0,
    )
}

fn entitled_as(
    grants: &CoreGrants,
    subject: &str,
    admitted: Option<&Arc<VirtualKey>>,
    grant: &str,
) -> bool {
    grants.check_admitted(&plane(), identity(subject).as_bytes(), admitted, grant)
}

#[test]
fn a_principal_granted_only_by_a_role_binding_is_entitled_to_that_grant() {
    let bindings = bindings_of(PROVIDER, "eng", role_binding(Some(&["gpt-x"]), &[]));
    let key = admitted_as(&bindings, PROVIDER, PERSON, &["eng"])
        .expect("admission admits a principal its role binding grants");
    let grants = bound_grants(&bindings);
    assert!(
        entitled_as(&grants, PERSON, Some(&key), "pool:gpt-x"),
        "ENTITLE refuses what the principal's role binding grants and admission admits"
    );
    assert!(!entitled_as(&grants, PERSON, Some(&key), "pool:gpt-y"));
    assert_eq!(
        entitled_as(&grants, PERSON, Some(&key), "pool:gpt-x"),
        approves(&key, Some("pool"), "gpt-x"),
        "ENTITLE and admission disagree on a role-bound principal"
    );
}

#[test]
fn a_principal_no_role_binding_grants_is_entitled_to_nothing() {
    let bindings = bindings_of(PROVIDER, "eng", role_binding(Some(&["*"]), &[]));
    // A role no binding names: admission admits no key, and ENTITLE has nothing to answer from.
    assert!(admitted_as(&bindings, PROVIDER, PERSON, &["ops"]).is_none());
    let grants = bound_grants(&bindings);
    assert!(!entitled_as(&grants, PERSON, None, "pool:gpt-x"));
    // A binding of another provider grants this provider's principal nothing.
    assert!(admitted_as(&bindings, "ldap", PERSON, &["eng"]).is_none());
    // The binding the principal was admitted under is gone from the serving generation: it stands no more.
    let key = admitted_as(&bindings, PROVIDER, PERSON, &["eng"]).expect("admitted under eng");
    let removed = bound_grants(&busbar_kernel::config::RoleBindings::new());
    assert!(
        !entitled_as(&removed, PERSON, Some(&key), "pool:gpt-x"),
        "a role binding removed since admission still entitles"
    );
}

#[test]
fn a_wildcard_role_binding_matches_its_providers_principals() {
    // `role_bindings.<provider>."*"` binds every principal of the provider that names no bound role.
    let bindings = bindings_of(PROVIDER, "*", role_binding(Some(&["*"]), &[]));
    let key = admitted_as(&bindings, PROVIDER, PERSON, &[])
        .expect("the provider's wildcard binding grants its principal");
    let grants = bound_grants(&bindings);
    assert!(entitled_as(&grants, PERSON, Some(&key), "pool:gpt-x"));
    assert!(entitled_as(&grants, PERSON, Some(&key), "pool:any-model"));
}

#[test]
fn a_role_binding_of_another_planes_kind_does_not_leak() {
    // A binding that grants every item of another plane (and states no pools) reaches no pool.
    let bindings = bindings_of(
        PROVIDER,
        "*",
        role_binding(None, &[("allowed_tools", &["*"])]),
    );
    let key = admitted_as(&bindings, PROVIDER, PERSON, &[]);
    let grants = bound_grants(&bindings);
    assert!(!entitled_as(&grants, PERSON, key.as_ref(), "pool:gpt-x"));
    assert!(!entitled_as(&grants, PERSON, key.as_ref(), "pool:*"));
    // A pool grant reaches only its pools, never an item of another kind.
    let set_bindings = bindings_of(PROVIDER, "*", role_binding(Some(&["gpt-x"]), &[]));
    let key = admitted_as(&set_bindings, PROVIDER, PERSON, &[]).expect("a pool binding grants");
    assert!(!entitled_as(
        &bound_grants(&set_bindings),
        PERSON,
        Some(&key),
        "pool:gpt-y"
    ));
}

#[test]
fn an_admitted_key_of_another_subject_or_an_admin_key_entitles_nothing() {
    let bindings = bindings_of(PROVIDER, "*", role_binding(Some(&["*"]), &[]));
    let grants = bound_grants(&bindings);
    let bob = admitted_as(&bindings, PROVIDER, "bob", &[]).expect("bob is admitted");
    assert!(
        !entitled_as(&grants, PERSON, Some(&bob), "pool:gpt-x"),
        "ENTITLE answered one principal's question with another principal's key"
    );
    assert!(!entitled_as(&grants, "", Some(&bob), "pool:gpt-x"));
    assert!(!grants.check_admitted(&plane(), &[], Some(&bob), "pool:gpt-x"));
}

#[test]
fn the_anonymous_principal_is_entitled_to_its_binding_alone() {
    let anonymous = busbar_kernel::auth::native_chain::ANONYMOUS;
    let bindings = bindings_of(anonymous, "*", role_binding(Some(&["gpt-x"]), &[]));
    let key = admitted_as(&bindings, anonymous, anonymous, &[])
        .expect("role_bindings.anonymous grants the anonymous principal");
    let grants = bound_grants(&bindings);
    assert!(entitled_as(&grants, anonymous, Some(&key), "pool:gpt-x"));
    assert!(!entitled_as(&grants, anonymous, Some(&key), "pool:gpt-y"));
    // Without the key admission judged it by, the anonymous principal stays refused (fail closed).
    assert!(!entitled_as(&grants, anonymous, None, "pool:gpt-x"));
}
