// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

fn register_planes() {
    crate::dist_root_install::install();
}

/// THE ADMIN TRUST VERBS (method, path under the admin prefix, the scope they are admitted at),
/// frozen. The planes declare them natively (`ROUTE_ADMIN`, answered by `port_admin` through
/// core-admin's fallback); the door-era `PlaneDecl::admin_routes` hook that listed them is gone
/// (695b0f9cb6), so the frozen table itself is what the admission gate is held to. The read-only
/// admin views a plane declares (plane-llm's `GET /models` and `GET /pools`) are rows too: every
/// mounted admin route carries a frozen scope.
const ADMIN_VERBS: [(&str, &str, &str); 8] = [
    ("GET", "/health", "ReadOnly"),
    ("GET", "/models", "ReadOnly"),
    ("GET", "/pools", "ReadOnly"),
    ("GET", "/tools/{name}/changes", "ReadOnly"),
    ("GET", "/tools/{name}/health", "ReadOnly"),
    ("POST", "/{term}/{name}/approve", "Full"),
    ("POST", "/agents/{name}/connect", "Full"),
    ("POST", "/tools/{name}/connect", "Full"),
];

#[test]
fn the_admin_route_table_method_path_scope_is_byte_identical() {
    use busbar_kernel::admin::gate::required_scope;

    register_planes();

    for (method, path, scope) in ADMIN_VERBS {
        let abs = format!("{}{}", busbar_kernel::api::ADMIN_PREFIX, path);
        let method = axum::http::Method::from_bytes(method.as_bytes()).expect("a method");
        let enforced = required_scope(&method, &abs);
        assert_eq!(
            format!("{enforced:?}"),
            scope,
            "{method} {abs}: the auth middleware ENFORCES {enforced:?}, not the frozen {scope} — \
             an admin trust verb is admitted at a scope other than its own"
        );
    }
}

/// Every admin route a linked plane image declares (`ROUTE_ADMIN`), as `(method, path, image)`:
/// read from the linked images' describes, the one source `port_routes::plan` mounts a plane
/// instance's admin table from (each `ROUTE_ADMIN` route verbatim, its pattern relative to the
/// admin prefix). Additive: every method bit of every route is one row.
fn mounted_plane_admin_routes() -> std::collections::BTreeSet<(String, String, String)> {
    use busbar_contract::route::method_bit;
    use busbar_plugin_abi::plane::ROUTE_ADMIN;
    const METHODS: [&str; 9] = [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
    ];

    register_planes();
    let process = crate::root::boot::images::process().expect("the process plugin resources");
    let plugins = busbar_kernel::config::PluginsCfg {
        enabled: false,
        ..Default::default()
    };
    let prepared = crate::root::boot::images::prepare(
        &process,
        &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
    )
    .map_err(|refusal| refusal.0)
    .expect("the linked images prepare as the start stage prepares them");
    let mut mounted = std::collections::BTreeSet::new();
    for (identity, _) in &prepared.aliases {
        let Some(describe) = prepared
            .images
            .described(identity)
            .and_then(|described| described.plane_describe())
        else {
            continue;
        };
        for route in describe
            .routes
            .iter()
            .filter(|r| r.flags & ROUTE_ADMIN != 0)
        {
            let mut named = 0;
            for method in METHODS {
                if route.methods & method_bit(method) != 0 {
                    named |= method_bit(method);
                    mounted.insert((
                        method.to_owned(),
                        route.pattern.to_string(),
                        identity.clone(),
                    ));
                }
            }
            assert_eq!(
                named, route.methods,
                "`{identity}` admin route {} `{}` states a method bit outside the vocabulary",
                route.route, route.pattern
            );
        }
    }
    mounted
}

/// THE DRIFT CHECK: the admin routes the linked planes mount are exactly the frozen table's rows
/// that core does not serve itself. A plane admin verb ADDED without a row in [`ADMIN_VERBS`] (so
/// with no frozen scope) fails here; a frozen row is served by exactly one of core and a plane.
#[test]
fn the_mounted_plane_admin_routes_are_the_frozen_table() {
    let mounted = mounted_plane_admin_routes();
    let core_serves = |method: &str, path: &str| {
        busbar_core_admin::verb::verb_for(
            method,
            &format!("{}{}", busbar_kernel::api::ADMIN_PREFIX, path),
        )
        .is_some()
    };
    let mounted_verbs: std::collections::BTreeSet<(String, String)> = mounted
        .iter()
        .map(|(method, path, _)| (method.clone(), path.clone()))
        .collect();
    assert_eq!(
        mounted_verbs.len(),
        mounted.len(),
        "two linked planes mount one admin method and path: {mounted:?}"
    );
    for (method, path, image) in &mounted {
        assert!(
            ADMIN_VERBS.iter().any(|(m, p, _)| m == method && p == path),
            "`{image}` mounts the admin verb {method} {path}, which the frozen ADMIN_VERBS table \
             does not hold: its admission scope is unfrozen"
        );
        assert!(
            !core_serves(method.as_str(), path.as_str()),
            "`{image}` mounts {method} {path}, which core's own verb table also serves"
        );
    }
    for (method, path, _) in ADMIN_VERBS {
        let by_plane = mounted_verbs.contains(&(method.to_owned(), path.to_owned()));
        assert!(
            by_plane != core_serves(method, path),
            "the frozen admin verb {method} {path} is served by exactly one of core and a linked \
             plane (plane: {by_plane})"
        );
    }
}

/// The planes whose section the frozen admin trust verbs are mounted under.
pub(super) fn verb_planes() -> Vec<&'static busbar_kernel::plane_driver::registry::PlaneDecl> {
    register_planes();
    let planes: Vec<_> = busbar_kernel::plane_driver::registry::plane_decls()
        .iter()
        .copied()
        .filter(|d| {
            ADMIN_VERBS.iter().any(|(_, path, _)| {
                path.trim_start_matches('/').split('/').next() == Some(d.config_section)
            })
        })
        .collect();
    assert!(
        planes.len() >= 2,
        "the linked roster carries at least two planes with admin trust verbs: {:?}",
        planes.iter().map(|d| d.key).collect::<Vec<_>>()
    );
    planes
}

#[test]
fn the_not_found_names_the_plane_s_own_subject() {
    for decl in verb_planes() {
        let refused = busbar_core_admin::planeverbs::registered(|| None::<()>)
            .expect_err("a lookup that resolved nothing must refuse");
        let rendered =
            busbar_core_admin::planeverbs::to_admin_error(decl.key, "billing", refused).message();
        assert!(
            rendered.contains(&format!("{} `billing`", decl.subject_noun)),
            "the `{}` refusal must name the plane's own subject noun: {rendered}",
            decl.key
        );
    }
}

#[tokio::test]
async fn the_audit_naming_is_derived_from_the_plane() {
    use busbar_kernel::audit::auditlog::AUDIT_LOG as AUDIT;

    use crate::root::test_plugins as plugins;
    use busbar_contract::json::JsonValueTrait as _;
    use std::sync::Arc;
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("admin-planeverbs-audit");
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    // The admin surface has a credential (BUSBAR-3115 refuses a deployment without one): the linked
    // first-party operator credential, bound as `main` binds it, with its token digest as settings.
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::root::test_plugins::bind_operator();
    let mut document = serde_json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = serde_json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::sha256(
            &std::fs::read(&operator_token).expect("read the test operator input"),
        ) },
    });
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the actual product builds the audit deployment");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, "configured-store")
        .await
        .expect("the actual configured Store binds boot rate history before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let _app = crate::root::real_store::hydrated(Arc::new(app)).await;
    let principal = busbar_contract::auth::AuthPrincipal(None);
    for decl in verb_planes() {
        assert_eq!(
            busbar_kernel::plane_driver::dispatch::plane_decl(decl.key).audit_kind,
            decl.audit_kind,
            "the registry resolves `{}` to its own declaration",
            decl.key
        );
        for verb in ["connect", "approve"] {
            let name = format!("k3-audit-{}-{verb}", decl.key);
            busbar_core_admin::planeverbs::audit(decl.key, verb, &name, "applied", &principal);
            busbar_kernel::audit::auditlog::flush_pending()
                .await
                .expect("the explicitly enqueued audit record is confirmed before reading");
            let resource = format!("{}:{name}", decl.audit_kind);
            let rows = AUDIT.list_filtered(0, 8, None, Some(&resource));
            assert_eq!(rows.len(), 1, "one audit row on `{resource}`: {rows:?}");
            assert_eq!(
                rows[0].action,
                format!("{}.{verb}", decl.audit_kind),
                "the action word is `<kind>.<verb>` for `{}`",
                decl.key
            );
        }
    }
}
