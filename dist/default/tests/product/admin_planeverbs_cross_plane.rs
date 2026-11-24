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
