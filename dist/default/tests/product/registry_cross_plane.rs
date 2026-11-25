// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_kernel::config::plane_sections::{config_sections_from, refuse_cross_plane_reference};
use busbar_kernel::plane_driver::registry::{
    build_dispatch, install_planes, plane_decl_for, PlaneDecl, PlaneDeclaration,
};
use busbar_kernel::test_hooks::merged_boot_plane_decls;
use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

fn builtin_plane_decls() -> &'static [&'static PlaneDecl] {
    register_planes();
    static PLANES: std::sync::OnceLock<Vec<&'static PlaneDecl>> = std::sync::OnceLock::new();
    PLANES.get_or_init(|| {
        ["pools", "tools", "agents"]
            .into_iter()
            .map(|section| {
                busbar_kernel::plane_driver::registry::plane_decl_for_config_section(section)
                    .unwrap_or_else(|| panic!("the distribution registers the `{section}:` plane"))
            })
            .collect()
    })
}

fn register_planes() {
    crate::dist_root_install::install();
}

fn owning(section: &str) -> &'static PlaneDecl {
    builtin_plane_decls()
        .iter()
        .copied()
        .find(|decl| {
            decl.config_section == section || decl.owned_config_sections.contains(&section)
        })
        .unwrap_or_else(|| panic!("the distribution registers the owner of `{section}:`"))
}

fn fallback() -> &'static PlaneDecl {
    builtin_plane_decls()
        .iter()
        .copied()
        .find(|decl| decl.fallback)
        .expect("the distribution registers its fallback plane")
}

fn canonical_keys() -> Vec<&'static str> {
    ["pools", "tools", "agents"]
        .iter()
        .map(|s| owning(s).key)
        .collect()
}

static WIDGET_PLANE: PlaneDecl = PlaneDecl {
    declaration: PlaneDeclaration {
        key: "widget",
        fallback: false,
        config_section: "widgets",
        scope_kinds: &["widget"],
        subject_noun: "fronted widget",
        admin_noun: "fronted-widget",
        audit_kind: "widget_thing",
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        price_optional: &[],
        billable_classes: &[],
        class_parents: &[],
        fee_units: &[],
        metric_families: &[],
        record_kinds: &[],
        required_config_sections: &[],
        trust_keys: &[],
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: busbar_contract::member_set::MemberSetWords::CORE,
        want_keys: &[],
        served_op_classes: &[],
        record_attributes: &[],
    },
    wire_format_names: |_| &["widgetrpc"],
    provider_protocols: |_| &[],
    claims: |_| Vec::new(),
    admission: |_| None,
    build: |_, _| None,
    routes: None,
    openapi: None,
    hydrate: None,
    start: None,
    config_validate: None,
    named_def_list: None,
    named_def_get: None,
    registry_contains: None,
    openapi_schemas: None,
    on_swap: None,
    parse_section: None,
    parse_endpoint: None,
    lower_endpoint: None,
    build_runtime: None,
    viewer: None,
    retain_verify_gates: None,
    default_section: None,
    door: None,
};

fn installed() -> Vec<&'static PlaneDecl> {
    merged_boot_plane_decls(&[&WIDGET_PLANE], builtin_plane_decls())
}

#[test]
fn an_installed_plane_reaches_the_cross_plane_refusal() {
    let sections = config_sections_from(&installed());

    let refusal = refuse_cross_plane_reference("widgets.reporter", "widgets.audit", &sections)
        .expect_err("a reach onto a registered plane's section is refused");
    assert!(
        refusal.contains("reaches onto the `widgets:` plane"),
        "the refusal must name the registered plane's own section: {refusal}"
    );
    assert!(
        refusal.contains("Did you mean the hook `audit`?"),
        "and must offer the bare name the operator probably meant: {refusal}"
    );

    let builtin_only = config_sections_from(builtin_plane_decls());
    let refusal = refuse_cross_plane_reference("widgets.reporter", "widgets.audit", &builtin_only)
        .expect_err("still refused, but for a different reason");
    assert!(
        !refusal.contains("reaches onto"),
        "unregistered: must NOT be diagnosed as a cross-plane reach: {refusal}"
    );
    assert!(
        refusal.contains("is not a bare name"),
        "unregistered: the generic diagnosis: {refusal}"
    );
}

#[test]
fn installed_planes_fold_ahead_and_the_builtin_order_is_unchanged() {
    let keys: Vec<&str> = installed().iter().map(|d| d.key).collect();
    let mut want = canonical_keys();
    want.push("widget");
    assert_eq!(keys, want);

    let builtin_keys: Vec<&str> = builtin_plane_decls().iter().map(|d| d.key).collect();
    assert_eq!(
        builtin_keys,
        canonical_keys(),
        "the layering order Plane::ALL has always reported"
    );
    assert_eq!(
        &keys[..3],
        builtin_keys.as_slice(),
        "the canonical three keep their order at the head; an unknown installed plane goes to the tail"
    );

    let sections = config_sections_from(&installed());
    assert_eq!(
        &sections[..3],
        &["pools", "tools", "agents"],
        "the plane sections keep their canonical layering order at the head"
    );
    assert_eq!(
        sections[3], "widgets",
        "an unknown installed plane's section sorts into its canonical (tail) plane slot, \
         after the three built-in planes and before the non-plane sections"
    );
    let mut without_widgets = sections.clone();
    without_widgets.retain(|s| *s != "widgets");
    assert_eq!(
        config_sections_from(builtin_plane_decls()),
        without_widgets,
        "removing the installed plane leaves the built-in grammar byte-identical"
    );
}

#[test]
fn a_same_key_registration_is_skipped_and_the_first_copy_wins() {
    let agents = owning("agents");
    let from_the_crate: &'static PlaneDecl = Box::leak(Box::new(PlaneDecl {
        declaration: agents.declaration,
        ..WIDGET_PLANE
    }));

    let folded = merged_boot_plane_decls(&[from_the_crate], builtin_plane_decls());
    let keys: Vec<&str> = folded.iter().map(|d| d.key).collect();
    assert_eq!(
        keys,
        canonical_keys(),
        "one entry per key: the built-in `agents:` row is skipped, not duplicated — and the \
         survivors are normalised to canonical layering order"
    );

    let entry = folded
        .iter()
        .find(|d| d.key == agents.key)
        .expect("the folded set has the `agents:` plane's entry");
    assert!(
        std::ptr::eq(*entry, from_the_crate),
        "the installed copy is the one that survives"
    );

    let sections = config_sections_from(&folded);
    assert_eq!(
        sections.iter().filter(|s| **s == "agents").count(),
        1,
        "`agents:` appears once: {sections:?}"
    );
}

#[test]
fn every_plane_key_answers_from_its_declaration() {
    register_planes();
    for decl in builtin_plane_decls() {
        let resolved = plane_decl_for(decl.key).expect("every built-in key resolves to a decl");
        assert_eq!(resolved.key, decl.key);
        assert_eq!(resolved.config_section, decl.config_section);
        assert_eq!(resolved.scope_kinds, decl.scope_kinds);
        assert_eq!(resolved.audit_kind, decl.audit_kind);
        assert_eq!(resolved.subject_noun, decl.subject_noun);
        assert_eq!(
            busbar_kernel::plane_driver::dispatch::wire_format_names(decl.key),
            (decl.wire_format_names)(decl)
        );
    }

    assert_eq!(
        busbar_kernel::plane_driver::dispatch::fallback_key(),
        fallback().key
    );
    for decl in builtin_plane_decls() {
        let by_key = busbar_kernel::plane_driver::dispatch::plane_decl(decl.key);
        assert_eq!(by_key.audit_kind, decl.audit_kind);
        assert_eq!(by_key.subject_noun, decl.subject_noun);
        assert_eq!(by_key.scope_kinds, decl.scope_kinds);
    }
}

#[test]
fn a_registered_plane_cannot_collide_with_a_builtin_vocabulary() {
    let folded = installed();
    let mut scope_kinds: Vec<&str> = folded
        .iter()
        .flat_map(|d| d.scope_kinds.iter().copied())
        .collect();
    let before = scope_kinds.len();
    scope_kinds.sort();
    scope_kinds.dedup();
    assert_eq!(
        before,
        scope_kinds.len(),
        "scope kinds collide: {scope_kinds:?}"
    );

    let mut audit_kinds: Vec<&str> = folded.iter().map(|d| d.audit_kind).collect();
    let before = audit_kinds.len();
    audit_kinds.sort();
    audit_kinds.dedup();
    assert_eq!(
        before,
        audit_kinds.len(),
        "audit kinds collide: {audit_kinds:?}"
    );

    let mut sections: Vec<&str> = folded.iter().map(|d| d.config_section).collect();
    let before = sections.len();
    sections.sort();
    sections.dedup();
    assert_eq!(
        before,
        sections.len(),
        "config sections collide: {sections:?}"
    );
}

#[test]
fn the_scope_kind_index_is_the_exact_inverse_of_scope_kind_at() {
    register_planes();
    use busbar_kernel::plane_driver::registry::{scope_kind_at, scope_kind_index};

    let kinds: Vec<&'static str> = std::iter::once("pool")
        .chain(
            builtin_plane_decls()
                .iter()
                .flat_map(|d| d.scope_kinds.iter().copied()),
        )
        .collect();
    assert!(kinds.len() > 1, "the builtin kind set must be non-trivial");
    for k in kinds {
        let idx = scope_kind_index(k)
            .unwrap_or_else(|| panic!("'{k}' is a declared kind but has no index"));
        assert_eq!(
            scope_kind_at(idx),
            Some(k),
            "encode/decode skew: index {idx} for '{k}' does not decode back to it"
        );
    }

    assert_eq!(
        scope_kind_index("no-plane-declares-this"),
        None,
        "an undeclared kind must have no index (fail-closed)"
    );
}

#[test]
fn install_planes_after_first_read_panics() {
    const CHILD: &str = "BUSBAR_REGISTRY_INSTALL_AFTER_READ_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let _ = busbar_kernel::config::plane_sections::config_sections();
        install_planes(&[]);
        panic!("install_planes accepted registration after the first read");
    }
    let test_name = concat!(module_path!(), "::install_planes_after_first_read_panics")
        .split_once("::")
        .expect("the mounted test has a module path")
        .1;
    let output = std::process::Command::new(std::env::current_exe().expect("the test executable"))
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .expect("run the registry first-read case in a fresh process");
    assert!(!output.status.success(), "late registration must panic");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("install_planes called after the plane list was first read"),
        "the production registry refuses late installation: {stderr}"
    );
}

static ALPHA_CLAIMS_FOO: PlaneDecl = PlaneDecl {
    declaration: PlaneDeclaration {
        key: "alpha",
        owned_config_sections: &["foo"],
        fee_units: &[],
        ..WIDGET_PLANE.declaration
    },
    ..WIDGET_PLANE
};

static BETA_CLAIMS_FOO: PlaneDecl = PlaneDecl {
    declaration: PlaneDeclaration {
        key: "beta",
        owned_config_sections: &["foo"],
        fee_units: &[],
        ..WIDGET_PLANE.declaration
    },
    ..WIDGET_PLANE
};

static GAMMA_CLAIMS_LIMITS: PlaneDecl = PlaneDecl {
    declaration: PlaneDeclaration {
        key: "gamma",
        owned_config_sections: &["limits"],
        fee_units: &[],
        ..WIDGET_PLANE.declaration
    },
    ..WIDGET_PLANE
};

#[test]
fn dup_claim_guard_fires_when_two_planes_claim_the_same_section() {
    let decls: Vec<&PlaneDeclaration> = vec![&ALPHA_CLAIMS_FOO, &BETA_CLAIMS_FOO];
    let err = busbar_kernel::plane_driver::registry::check_owned_config_claims(
        &decls,
        &busbar_kernel::plane_driver::registry::core_owned_sections(),
    )
    .expect_err("two planes claiming section `foo` MUST be refused — one plane's grammar would answer for the other's");
    assert!(
        err.contains("foo") && err.contains("alpha") && err.contains("beta"),
        "the refusal must name the contested section and both claimants, got: {err}"
    );
}

#[test]
fn dup_claim_guard_fires_when_a_plane_claims_a_core_owned_section() {
    let decls: Vec<&PlaneDeclaration> = vec![&GAMMA_CLAIMS_LIMITS];
    let err = busbar_kernel::plane_driver::registry::check_owned_config_claims(
        &decls,
        &busbar_kernel::plane_driver::registry::core_owned_sections(),
    )
    .expect_err("claiming `limits` while core owns it MUST be refused — the grammar would be declared twice");
    assert!(
        err.contains("limits") && err.contains("gamma"),
        "the refusal must name the core-owned section and the claimant, got: {err}"
    );
}

static ONE_CLAIMS_GIZMOS: PlaneDecl = PlaneDecl {
    declaration: PlaneDeclaration {
        key: "gizmo-first-claimant",
        owned_config_sections: &["gizmos"],
        fee_units: &[],
        ..WIDGET_PLANE.declaration
    },
    ..WIDGET_PLANE
};

static TWO_CLAIMS_GIZMOS: PlaneDecl = PlaneDecl {
    declaration: PlaneDeclaration {
        key: "gizmo-second-claimant",
        owned_config_sections: &["gizmos"],
        fee_units: &[],
        ..WIDGET_PLANE.declaration
    },
    ..WIDGET_PLANE
};

#[test]
fn dup_claim_guard_admits_a_lone_claim_and_refuses_a_section_collision() {
    busbar_kernel::plane_driver::registry::check_owned_config_claims(
        &[&ONE_CLAIMS_GIZMOS],
        &busbar_kernel::plane_driver::registry::core_owned_sections(),
    )
    .expect("`gizmos` is not core-owned and has one claimant — the lone claim must be admitted");

    let err = busbar_kernel::plane_driver::registry::check_owned_config_claims(
        &[&ONE_CLAIMS_GIZMOS, &TWO_CLAIMS_GIZMOS],
        &busbar_kernel::plane_driver::registry::core_owned_sections(),
    )
    .expect_err("two planes claiming `gizmos` MUST be refused — one plane's grammar would answer for the other's");
    assert!(
        err.contains("gizmos")
            && err.contains("gizmo-first-claimant")
            && err.contains("gizmo-second-claimant"),
        "the refusal must name the contested section and both claimants, got: {err}"
    );
}

#[test]
fn dup_claim_guard_passes_for_the_shipped_registry() {
    let decls = merged_boot_plane_decls(&[], builtin_plane_decls());
    busbar_kernel::plane_driver::registry::check_owned_config_claims(
        &decls.iter().map(|d| &d.declaration).collect::<Vec<_>>(),
        &busbar_kernel::plane_driver::registry::core_owned_sections(),
    )
    .expect("the shipped roster's owned-config claims must pass the dup-claim guard");

    for decl in &decls {
        for owned in decl.owned_config_sections {
            assert!(
                !decls
                    .iter()
                    .any(|other| other.key != decl.key && other.config_section == *owned),
                "plane `{}` claims `{owned}`, which another shipped plane declares as its section",
                decl.key
            );
        }
    }
}

#[test]
fn r2_a_mounted_plane_with_no_admission_refuses_boot() {
    static MOUNTS_BUT_NEVER_ADMITS: PlaneDecl = PlaneDecl {
        declaration: PlaneDeclaration {
            key: "widget",
            fallback: false,
            config_section: "widgets",
            scope_kinds: &["widget"],
            subject_noun: "fronted widget",
            admin_noun: "fronted-widget",
            audit_kind: "widget_thing",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            caller_credential_refusal: None,
            metric_labels: &[],
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
        },
        wire_format_names: |_| &["widgetrpc"],
        provider_protocols: |_| &[],

        claims: |_| vec![("/widget".to_string(), "widgetrpc")],
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    };
    let unit = ();
    let mut slots: BTreeMap<&'static str, &dyn Any> = BTreeMap::new();
    slots.insert("widget", &unit);

    let err = build_dispatch(&[&MOUNTS_BUT_NEVER_ADMITS], &slots, false)
        .expect_err("a plane that mounts a path but binds no admission must refuse boot");
    assert!(
        err.contains("widget"),
        "the refusal names the offending plane: {err}"
    );
    assert!(
        err.contains("bound no admission"),
        "the refusal says what is missing: {err}"
    );

    assert!(
        build_dispatch(&[&MOUNTS_BUT_NEVER_ADMITS], &slots, true).is_err(),
        "a non-door plane with no audience is refused even under a key chain"
    );

    static MOUNTS_NOTHING: PlaneDecl = PlaneDecl {
        declaration: PlaneDeclaration {
            key: "widget",
            fallback: false,
            config_section: "widgets",
            scope_kinds: &["widget"],
            subject_noun: "fronted widget",
            admin_noun: "fronted-widget",
            audit_kind: "widget_thing",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            caller_credential_refusal: None,
            metric_labels: &[],
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
        },
        wire_format_names: |_| &["widgetrpc"],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    };
    let dispatch = build_dispatch(&[&MOUNTS_NOTHING], &slots, false)
        .expect("a plane that claims no path needs no admission");
    // `mounted_keys` went with its lint escape (caa7d06374); a plane mounts iff it has a mount.
    assert!(
        dispatch.mount_of(MOUNTS_NOTHING.key).is_none(),
        "and it mounts nothing"
    );
}

#[tokio::test]
async fn r2_boot_a_plane_whose_start_errs_refuses_boot() {
    static REFUSES_START: PlaneDecl = PlaneDecl {
        declaration: PlaneDeclaration {
            key: "refuser",
            fallback: false,
            config_section: "refusers",
            scope_kinds: &["refuser"],
            subject_noun: "refuser",
            admin_noun: "refuser",
            audit_kind: "refuser",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            caller_credential_refusal: None,
            metric_labels: &[],
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
        },
        wire_format_names: |_| &["refrpc"],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: Some(|_ctx| Err("refuser: outbound client identity did not resolve".to_string())),
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    };
    register_planes();
    let store = crate::root::test_plugins::linked_store_module();
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "store": { "module": store },
            "auth": { "chain": [] },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual app deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &HashMap::new())
        .expect("the actual app deployment resolves");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the production root builds the app and opens its real store through the ABI");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, store)
        .await
        .expect("the configured Store binds the boot rate authority before activation");
    limits.keep().await.expect("the actual app's limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    assert!(
        app.governance.is_some(),
        "the actual store supplies governance"
    );
    let app = Arc::new(app);
    let handle = Arc::new(busbar_kernel::state::AppHandle::new(app));
    let ctx = busbar_kernel::plane_driver::registry::BootCtx::for_start(
        &handle,
        std::collections::BTreeMap::new(),
    );

    let err = busbar_kernel::boot::run_start_hooks(&[&REFUSES_START], &ctx)
        .expect_err("a plane whose start returns Err must refuse boot, not continue");
    assert!(
        err.contains("refuser: outbound client identity did not resolve"),
        "the boot refusal carries the plane hook's own message verbatim: {err}"
    );

    static STARTS_CLEAN: PlaneDecl = PlaneDecl {
        declaration: PlaneDeclaration {
            key: "clean",
            fallback: false,
            config_section: "cleans",
            scope_kinds: &["clean"],
            subject_noun: "clean",
            admin_noun: "clean",
            audit_kind: "clean",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            caller_credential_refusal: None,
            metric_labels: &[],
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
        },
        wire_format_names: |_| &["cleanrpc"],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: Some(|_ctx| Ok(())),
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    };
    busbar_kernel::boot::run_start_hooks(&[&STARTS_CLEAN, &WIDGET_PLANE], &ctx)
        .expect("an Ok start and a None-start plane do not refuse boot");
}

#[tokio::test]
async fn r2_boot_a_plane_whose_hydrate_errs_refuses_boot() {
    static REFUSES_HYDRATE: PlaneDecl = PlaneDecl {
        declaration: PlaneDeclaration {
            key: "refuser",
            fallback: false,
            config_section: "refusers",
            scope_kinds: &["refuser"],
            subject_noun: "refuser",
            admin_noun: "refuser",
            audit_kind: "refuser",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            caller_credential_refusal: None,
            metric_labels: &[],
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
        },
        wire_format_names: |_| &["refrpc"],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: Some(|_ctx| Err("refuser: durable task state did not verify".to_string())),
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    };
    register_planes();
    let store = crate::root::test_plugins::linked_store_module();
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "store": { "module": store },
            "auth": { "chain": [] },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual app deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &HashMap::new())
        .expect("the actual app deployment resolves");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the production root builds the app and opens its real store through the ABI");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, store)
        .await
        .expect("the configured Store binds the boot rate authority before activation");
    limits.keep().await.expect("the actual app's limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    assert!(
        app.governance.is_some(),
        "the actual store supplies governance"
    );
    let app = Arc::new(app);
    let ctx = busbar_kernel::plane_driver::registry::BootCtx::for_hydrate(&app);

    let err = busbar_kernel::boot::run_hydrate_hooks(&[&REFUSES_HYDRATE], &ctx)
        .expect_err("a plane whose hydrate returns Err must refuse boot");
    assert!(
        err.contains("refuser: durable task state did not verify"),
        "the boot refusal carries the plane hook's own message verbatim: {err}"
    );
}
