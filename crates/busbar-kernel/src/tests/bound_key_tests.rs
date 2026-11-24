// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The role-binding key a principal earns on the admission path ([`App::bound_key`], what
//! `auth::native_data::governed_key` admits an identity or an issued grant as): pinned byte for
//! byte for representative principals, equal to what `governance::synthesize_bound_key` writes,
//! judged by each generation's own bindings, and computed once per principal per generation (no
//! allocation, so no JSON serialisation, once warm).

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::records::{ScopeRef, VirtualKey};

use crate::auth::native_chain::{ANONYMOUS, ISSUED};
use crate::config::auth::UNGOVERNED_ROLE;
use crate::config::RoleBindingCfg;
use crate::state::App;

/// The root term the pinned generation's grants are named under (`allowed_bkpin`). No other test
/// declares it.
const TERM: &str = "bkpin";
const KIND: &str = "bkpin_a";
const PROVIDER: &str = "provider-42";

fn role(group: Option<&str>, names: &[&str]) -> RoleBindingCfg {
    RoleBindingCfg {
        group: group.map(String::from),
        admin_scope: None,
        verbs: None,
        plane_grants: if names.is_empty() {
            BTreeMap::new()
        } else {
            BTreeMap::from([(
                format!("allowed_{TERM}"),
                names.iter().map(|name| String::from(*name)).collect(),
            )])
        },
        allow_caller_credential: Vec::new(),
    }
}

fn pinned_generation() -> App {
    crate::plane_grants::grant::declare_root_term(TERM, [KIND]);
    let mut app = (*crate::inbound::native::tests::app()).clone();
    app.rebind(BTreeMap::from([
        (
            PROVIDER.into(),
            BTreeMap::from([
                ("reader".into(), role(Some("readers"), &["chat"])),
                ("writer".into(), role(None, &["chat", "embed"])),
            ]),
        ),
        (
            ANONYMOUS.into(),
            BTreeMap::from([(UNGOVERNED_ROLE.into(), role(None, &[]))]),
        ),
        (
            ISSUED.into(),
            BTreeMap::from([("tools:read".into(), role(Some("issued"), &["chat"]))]),
        ),
    ]));
    app
}

fn bound(app: &App, module: &str, id: &str, roles: &[&str]) -> Option<Arc<VirtualKey>> {
    app.bound_key(module, id, || roles.iter().copied())
}

/// What `synthesize_bound_key` writes for the same principal under the same bindings.
fn synthesized(app: &App, module: &str, id: &str, roles: &[&str]) -> Option<Arc<VirtualKey>> {
    let principal = crate::auth::Principal {
        id: id.into(),
        name: None,
        roles: roles.iter().map(|role| String::from(*role)).collect(),
        ttl_secs: None,
    };
    crate::governance::synthesize_bound_key(module, &principal, app.role_bindings())
}

fn scope(value: &str) -> ScopeRef {
    ScopeRef {
        kind: KIND.into(),
        value: value.into(),
    }
}

struct Pin {
    module: &'static str,
    id: &'static str,
    roles: &'static [&'static str],
    marker: &'static str,
    group: Option<&'static str>,
    scopes: Option<Vec<ScopeRef>>,
}

fn pins() -> Vec<Pin> {
    vec![
        // An identity holding one bound role and one unbound one.
        Pin {
            module: PROVIDER,
            id: "alice",
            roles: &["reader", "viewer"],
            marker: r#"principal:{"id":"alice","module":"provider-42","roles":["reader","viewer"]}"#,
            group: Some("readers"),
            scopes: Some(vec![scope("chat")]),
        },
        // Two bound roles: the union in the order asserted, the first group stated.
        Pin {
            module: PROVIDER,
            id: "bob",
            roles: &["writer", "reader"],
            marker: r#"principal:{"id":"bob","module":"provider-42","roles":["writer","reader"]}"#,
            group: Some("readers"),
            scopes: Some(vec![scope("chat"), scope("embed")]),
        },
        // The anonymous principal: roleless, earning the ungoverned binding (no grant list).
        Pin {
            module: ANONYMOUS,
            id: "anonymous",
            roles: &[],
            marker: r#"principal:{"id":"anonymous","module":"anonymous","roles":[]}"#,
            group: None,
            scopes: None,
        },
        // A grant core's issuer issued: its scopes are its roles under the issuer's name.
        Pin {
            module: ISSUED,
            id: "client-7",
            roles: &["tools:read"],
            marker: r#"principal:{"id":"client-7","module":"issuer","roles":["tools:read"]}"#,
            group: Some("issued"),
            scopes: Some(vec![scope("chat")]),
        },
    ]
}

/// (b) The key's bytes, pinned: the bound marker, its identity, group and grant, and every byte
/// of its serialized form equal to what `synthesize_bound_key` writes, on first use and on reuse.
#[test]
fn the_bound_key_is_pinned_byte_for_byte_for_representative_principals() {
    let app = pinned_generation();
    for pin in pins() {
        let direct = synthesized(&app, pin.module, pin.id, pin.roles)
            .unwrap_or_else(|| panic!("{} earns a key", pin.id));
        let first = bound(&app, pin.module, pin.id, pin.roles).expect("the gate's key");
        let again = bound(&app, pin.module, pin.id, pin.roles).expect("the gate's key, reused");
        for key in [&first, &again] {
            assert_eq!(key.generation_hash, pin.marker, "{}", pin.id);
            assert_eq!(key.id, pin.id);
            assert_eq!(
                key.name, pin.id,
                "no display name: the key is named by its id"
            );
            assert_eq!(key.group.as_deref(), pin.group, "{}", pin.id);
            assert_eq!(key.allowed_scopes, pin.scopes, "{}", pin.id);
            assert!(key.enabled);
            assert_eq!(key.expires_at, None);
            assert_eq!(key.deleted_at, None);
            assert!(
                **key == *direct,
                "{}: the same key synthesize writes",
                pin.id
            );
            assert_eq!(
                busbar_contract::json::to_vec(&**key).unwrap(),
                busbar_contract::json::to_vec(&*direct).unwrap(),
                "{}: byte-identical to the synthesized key",
                pin.id
            );
        }
        // The key the gate admits as round-trips through the bound marker as the same principal.
        let (module, principal) =
            crate::governance::bound_admission(&first).expect("a bound marker");
        assert_eq!(module, pin.module);
        assert_eq!(principal.id, pin.id);
        assert_eq!(principal.roles, pin.roles);
    }
}

/// (b) What earns nothing still earns nothing, on first use and on reuse.
#[test]
fn a_principal_the_bindings_grant_nothing_earns_no_key_on_reuse_either() {
    let app = pinned_generation();
    let refused: [(&str, &str, &[&str]); 4] = [
        (PROVIDER, "carol", &["viewer"]),
        (PROVIDER, "dave", &[]),
        (PROVIDER, "vk_reserved", &["reader"]),
        ("unbound-provider", "erin", &["reader"]),
    ];
    for (module, id, roles) in refused {
        assert!(synthesized(&app, module, id, roles).is_none(), "{id}");
        assert!(bound(&app, module, id, roles).is_none(), "{id}");
        assert!(bound(&app, module, id, roles).is_none(), "{id}, reused");
    }
}

/// (b) The same principal is judged by each generation's own bindings: a key earned under one
/// generation is never what the next generation (its clone, re-bound) admits, nor the reverse.
#[test]
fn each_generation_judges_the_principal_by_its_own_bindings() {
    let prior = pinned_generation();
    let warm = bound(&prior, PROVIDER, "alice", &["reader"]).expect("bound under the prior");
    assert_eq!(warm.group.as_deref(), Some("readers"));

    let mut next = prior.clone();
    next.role_bindings_mut()
        .get_mut(PROVIDER)
        .unwrap()
        .insert("reader".into(), role(Some("moved"), &["embed"]));
    let rebound = bound(&next, PROVIDER, "alice", &["reader"]).expect("bound under the next");
    assert_eq!(rebound.group.as_deref(), Some("moved"));
    assert_eq!(rebound.allowed_scopes, Some(vec![scope("embed")]));
    assert!(*rebound == *synthesized(&next, PROVIDER, "alice", &["reader"]).unwrap());

    let mut revoked = prior.clone();
    revoked
        .role_bindings_mut()
        .get_mut(PROVIDER)
        .unwrap()
        .remove("reader");
    assert!(bound(&revoked, PROVIDER, "alice", &["reader"]).is_none());

    // The prior generation still admits exactly what it did.
    let still = bound(&prior, PROVIDER, "alice", &["reader"]).unwrap();
    assert!(*still == *warm);
}

/// Condition 2: bindings edited on an App that already bound keys judge the very next admission.
/// An edit in place, a removal and a wholesale replacement each drop every key bound before them:
/// the App's own type does it, not a convention that callers clone first.
#[test]
fn a_binding_edit_on_a_warm_app_judges_the_next_admission_by_the_edit() {
    let mut app = pinned_generation();
    let warm = bound(&app, PROVIDER, "alice", &["reader"]).expect("bound before the edit");
    assert_eq!(warm.group.as_deref(), Some("readers"));
    assert!(bound(&app, ANONYMOUS, "anonymous", &[]).is_some());

    app.role_bindings_mut()
        .get_mut(PROVIDER)
        .unwrap()
        .insert("reader".into(), role(Some("moved"), &["embed"]));
    let edited = bound(&app, PROVIDER, "alice", &["reader"]).expect("bound after the edit");
    assert_eq!(
        edited.group.as_deref(),
        Some("moved"),
        "the key bound before the edit is never served after it"
    );
    assert_eq!(edited.allowed_scopes, Some(vec![scope("embed")]));
    assert!(*edited == *synthesized(&app, PROVIDER, "alice", &["reader"]).unwrap());

    app.role_bindings_mut()
        .get_mut(PROVIDER)
        .unwrap()
        .remove("reader");
    assert!(
        bound(&app, PROVIDER, "alice", &["reader"]).is_none(),
        "a removed binding grants nothing on the next admission"
    );

    app.rebind(BTreeMap::new());
    assert!(
        bound(&app, ANONYMOUS, "anonymous", &[]).is_none(),
        "replaced bindings judge the next admission"
    );
}

/// (b) A grant kind a plane image declares after a key was first computed is in the key from then
/// on, as `synthesize_bound_key` reads it (the declared kinds are process-wide and additive).
#[test]
fn a_kind_declared_after_first_use_is_granted_from_then_on() {
    const LATE_TERM: &str = "bklate";
    crate::plane_grants::grant::declare_root_term(LATE_TERM, ["bklate_a"]);
    let mut app = (*crate::inbound::native::tests::app()).clone();
    app.rebind(BTreeMap::from([(
        PROVIDER.into(),
        BTreeMap::from([(
            "reader".into(),
            RoleBindingCfg {
                group: None,
                admin_scope: None,
                verbs: None,
                plane_grants: BTreeMap::from([(
                    format!("allowed_{LATE_TERM}"),
                    vec![String::from("chat")],
                )]),
                allow_caller_credential: Vec::new(),
            },
        )]),
    )]));
    let kinds = |key: &VirtualKey| -> Vec<String> {
        key.allowed_scopes
            .iter()
            .flatten()
            .map(|scope| scope.kind.clone())
            .collect()
    };
    let before = bound(&app, PROVIDER, "alice", &["reader"]).unwrap();
    assert_eq!(kinds(&before), ["bklate_a"]);
    crate::plane_grants::grant::declare_root_term(LATE_TERM, ["bklate_b"]);
    let after = bound(&app, PROVIDER, "alice", &["reader"]).unwrap();
    assert_eq!(kinds(&after), ["bklate_a", "bklate_b"]);
    assert!(*after == *synthesized(&app, PROVIDER, "alice", &["reader"]).unwrap());
}

/// (c) Once a principal's key is computed for a generation, the admission path reuses it: no
/// allocation on this thread (so no principal copy, no scope union and no JSON marker serialised).
#[cfg(not(target_env = "msvc"))]
#[test]
fn a_warm_bound_key_costs_no_allocation() {
    const CALLS: usize = 64;
    let app = pinned_generation();
    for pin in pins() {
        let warm = bound(&app, pin.module, pin.id, pin.roles).expect("the gate's key");
        crate::ThreadAllocated::reset();
        for _ in 0..CALLS {
            let key = bound(&app, pin.module, pin.id, pin.roles).expect("the gate's key");
            assert!(
                Arc::ptr_eq(&key, &warm),
                "{}: the generation's one key",
                pin.id
            );
            drop(key);
        }
        let bytes = crate::ThreadAllocated::bytes();
        assert_eq!(
            bytes, 0,
            "{}: {CALLS} warm admissions allocated {bytes} bytes",
            pin.id
        );
    }
    // A principal earning nothing is remembered as earning nothing.
    let _ = bound(&app, PROVIDER, "carol", &["viewer"]);
    crate::ThreadAllocated::reset();
    for _ in 0..CALLS {
        assert!(bound(&app, PROVIDER, "carol", &["viewer"]).is_none());
    }
    assert_eq!(crate::ThreadAllocated::bytes(), 0);
}

/// Condition 1, the registered planes: the grant kinds a key carries are also read from the
/// process plane list (`registry::plane_decls`), which a publication of the registered planes
/// replaces whole: it can add a kind or take one away. A key bound before such a publication is
/// never served after it: the next admission's key is what `synthesize_bound_key` writes under the
/// planes as they are now, widened and narrowed alike.
///
/// The plane list is process-wide, so the fixture runs alone in its own child process.
#[test]
fn a_registered_plane_publication_judges_the_next_admission_by_the_planes_it_publishes() {
    use crate::test_hooks::member_sets::{bind, Described};
    const CHILD: &str = "BUSBAR_BOUND_KEY_PLANE_PUBLICATION_CHILD";
    const WITNESS: &str = "bound key plane publication fixture completed";
    const PLANE_TERM: &str = "bkplane";
    if std::env::var_os(CHILD).is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the plane publication fixture in its own process");
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains(WITNESS),
            "plane publication fixture failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    let plane = |scope_kinds: &'static [&'static str]| Described {
        key: "bkplane-instance",
        fallback: false,
        root_term: PLANE_TERM,
        words: busbar_contract::member_set::MemberSetWords::CORE,
        scope_kinds,
        member_paths: &["/members/*"],
        member_set_paths: &["/*"],
    };
    let kinds = |key: &VirtualKey| -> Vec<String> {
        key.allowed_scopes
            .iter()
            .flatten()
            .map(|scope| scope.kind.clone())
            .collect()
    };
    bind(&[plane(&["bkplane_a"])]);
    let mut app = (*crate::inbound::native::tests::app()).clone();
    app.rebind(BTreeMap::from([(
        PROVIDER.into(),
        BTreeMap::from([(
            "reader".into(),
            RoleBindingCfg {
                group: None,
                admin_scope: None,
                verbs: None,
                plane_grants: BTreeMap::from([(
                    format!("allowed_{PLANE_TERM}"),
                    vec![String::from("chat")],
                )]),
                allow_caller_credential: Vec::new(),
            },
        )]),
    )]));
    let same_as_synthesis = |app: &App| {
        let served = bound(app, PROVIDER, "alice", &["reader"]);
        let direct = synthesized(app, PROVIDER, "alice", &["reader"]);
        assert!(
            served.as_deref() == direct.as_deref(),
            "the key served is not what synthesis writes under the planes published now"
        );
        served
    };
    let before = same_as_synthesis(&app).expect("bound under the first publication");
    assert_eq!(kinds(&before), ["bkplane_a"]);

    // Widened: a kind the plane now declares is granted from the next admission on.
    bind(&[plane(&["bkplane_a", "bkplane_b"])]);
    let widened = same_as_synthesis(&app).expect("bound under the widened publication");
    assert_eq!(kinds(&widened), ["bkplane_a", "bkplane_b"]);

    // Narrowed: a kind the plane no longer declares is not granted from the next admission on.
    bind(&[plane(&["bkplane_b"])]);
    let narrowed = same_as_synthesis(&app).expect("bound under the narrowed publication");
    assert_eq!(kinds(&narrowed), ["bkplane_b"]);

    println!("{WITNESS}");
}

/// The judge the admission path used before the key table (`App::bound_key` at 333d78253c, the
/// behaviour-preserving seam over what `governed_key` synthesized per request): kept compiled in
/// the test build as the differential reference.
fn old_judge(app: &App, module: &str, id: &str, roles: &[&str]) -> Option<Arc<VirtualKey>> {
    let principal = crate::auth::Principal {
        id: id.into(),
        name: None,
        roles: roles.iter().map(|role| String::from(*role)).collect(),
        ttl_secs: None,
    };
    crate::governance::synthesize_bound_key(module, &principal, app.role_bindings())
}

/// Differential: the old judge and the new one (the generation's key table) on the same inputs,
/// over every principal built from a spread of modules, ids (reserved namespaces, the anonymous
/// id, the empty id) and role lists (none, unbound, repeated, reordered, the ungoverned role),
/// cold and warm, under the pinned generation and under a clone re-bound differently. Every
/// outcome is identical: the same refusal, or a key whose serialized bytes are the same.
#[test]
fn the_key_table_judges_exactly_as_the_old_judge_on_the_same_inputs() {
    let modules = [PROVIDER, ANONYMOUS, ISSUED, "unbound-provider"];
    let ids = [
        "alice",
        "bob",
        "anonymous",
        "client-7",
        "vk_reserved",
        "group:reserved",
        "",
    ];
    let role_lists: [&[&str]; 10] = [
        &[],
        &["reader"],
        &["writer"],
        &["viewer"],
        &["tools:read"],
        &[UNGOVERNED_ROLE],
        &["reader", "writer"],
        &["writer", "reader"],
        &["reader", "reader"],
        &["viewer", "reader", "tools:read"],
    ];
    let first = pinned_generation();
    let mut second = first.clone();
    second
        .role_bindings_mut()
        .get_mut(PROVIDER)
        .unwrap()
        .insert("viewer".into(), role(Some("viewers"), &["embed"]));
    second.role_bindings_mut().remove(ANONYMOUS);
    let bytes = |key: &Option<Arc<VirtualKey>>| {
        key.as_deref()
            .map(|key| busbar_contract::json::to_vec(key).expect("a key serializes"))
    };
    let mut compared = 0usize;
    for app in [&first, &second] {
        for pass in ["cold", "warm"] {
            for module in modules {
                for id in ids {
                    for roles in role_lists {
                        let old = old_judge(app, module, id, roles);
                        let new = bound(app, module, id, roles);
                        assert_eq!(
                            bytes(&new),
                            bytes(&old),
                            "{pass}: {module}/{id:?}/{roles:?}: the key table judged otherwise"
                        );
                        compared += 1;
                    }
                }
            }
        }
    }
    assert_eq!(
        compared,
        2 * 2 * modules.len() * ids.len() * role_lists.len()
    );
}
