// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WP1-GAP-plane-sections r3 (adopted) §2.2, conditions A-C4 and B3.

use super::*;

use busbar_plugin_abi::plane::{tag as t, RouteRec, ROUTE_LINE};
use busbar_plugin_abi::types::KindCode;

const CORE: [&str; 4] = ["auth", "store", "export", "issuer"];

fn core(key: &str) -> bool {
    CORE.contains(&key)
}

/// Core's rule (`recognizer::section_key`), over this test's core keys.
fn key<'a>(root_term: Option<&'a str>, instance: &'a str) -> &'a str {
    root_term.filter(|term| !core(term)).unwrap_or(instance)
}

#[test]
fn a_plane_answers_to_its_alias_else_its_identity() {
    let sections = plane_sections(
        [
            ("busbar-plane-tools", "tools", None),
            ("acme-plane", "", None),
        ],
        core,
        key,
    )
    .expect("distinct instance names");
    assert_eq!(
        sections.identity_of_section("tools"),
        Some("busbar-plane-tools")
    );
    assert_eq!(
        sections.identity_of_section("acme-plane"),
        Some("acme-plane")
    );
    assert_eq!(
        sections.identity_of_section("busbar-plane-tools"),
        None,
        "an aliased plane answers to its alias only"
    );
    assert_eq!(
        sections.identity_of_section("interactions"),
        None,
        "a dev shape names no plane (rule R)"
    );
    assert_eq!(
        sections.names().collect::<Vec<_>>(),
        ["acme-plane", "tools"]
    );
}

/// DESIGN-REFINE G2: a section is keyed by the root term the plane states; a plane stating none,
/// or a core key, is keyed by its instance name.
#[test]
fn a_planes_section_key_is_its_root_term() {
    let sections = plane_sections(
        [
            ("busbar-plane-models", "models", Some("pools")),
            ("busbar-plane-tools", "tools", Some("store")),
            ("acme-plane", "", None),
        ],
        core,
        key,
    )
    .expect("distinct keys");
    assert_eq!(
        sections.section_keys().collect::<Vec<_>>(),
        [
            ("acme-plane", "acme-plane"),
            ("pools", "models"),
            ("tools", "tools")
        ]
    );
    assert_eq!(
        sections.identity_of_section("models"),
        Some("busbar-plane-models"),
        "the instance name stays the identity's name"
    );
}

#[test]
fn two_planes_stating_one_root_term_are_refused_naming_both() {
    let refused = plane_sections(
        [
            ("one", "tools", Some("tools")),
            ("two", "tools2", Some("tools")),
        ],
        core,
        key,
    )
    .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the plane images `one` and `two` both answer to the configuration section `tools:`; \
         remove one"
    );
    let against_a_name = plane_sections(
        [("one", "tools", None), ("two", "tools2", Some("tools"))],
        core,
        key,
    )
    .unwrap_err();
    assert!(
        matches!(against_a_name, InstanceNameRefusal::SharedKey { ref key, .. } if key == "tools"),
        "{against_a_name}"
    );
}

#[test]
fn two_planes_answering_one_instance_name_are_refused() {
    let refused = plane_sections(
        [("one", "models", None), ("two", "models", None)],
        core,
        key,
    )
    .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the plane images `one` and `two` both answer to the instance name `models`; remove one"
    );
}

/// B3: the collision check compares the instance name and labels the field it compared.
#[test]
fn a_plane_named_like_a_core_section_is_refused_naming_the_compared_field() {
    let by_alias = plane_sections([("busbar-plane-x", "store", None)], core, key).unwrap_err();
    assert_eq!(
        by_alias.to_string(),
        "plane `busbar-plane-x`: its alias `store` names a core configuration section; a plane \
         instance may not take a core section's name"
    );
    let by_identity = plane_sections([("auth", "", None)], core, key).unwrap_err();
    assert_eq!(
        by_identity.to_string(),
        "plane `auth`: its identity `auth` names a core configuration section; a plane instance \
         may not take a core section's name"
    );
}

fn plane(routes: &[u32]) -> Described {
    use busbar_plugin_abi::records::{Records, Reply, Writer as _};
    let mut reply = Reply::new();
    for (i, flags) in routes.iter().enumerate() {
        let rec = RouteRec {
            route: i as u32 + 1,
            methods: 1,
            flags: *flags,
            auth: 1,
        };
        reply.put_pod_tail(t::D_ROUTE, &rec, b"/r").unwrap();
    }
    Described {
        kind: KindCode::Plane,
        methods: 0,
        facts: 0,
        items: Records::new(reply.as_bytes())
            .map(|rec| {
                let rec = rec.unwrap();
                (rec.tag, rec.body.to_vec())
            })
            .collect(),
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    }
}

#[test]
fn a_line_route_is_read_from_the_admitted_describe() {
    assert!(declares_line_route(&plane(&[0, ROUTE_LINE])));
    assert!(!declares_line_route(&plane(&[0, 0])));
    let mut store = plane(&[ROUTE_LINE]);
    store.kind = KindCode::Store;
    assert!(!declares_line_route(&store), "only a plane serves lines");
}

/// A-C4: judged over the admitted planes, before any instance opens.
#[test]
fn stdio_binds_exactly_one_line_plane() {
    assert_eq!(
        stdio_instance([("models", false), ("tools", true)]),
        Ok("tools")
    );
    assert_eq!(
        stdio_instance([("models", false)]).unwrap_err().to_string(),
        "`--stdio`: no configured plane serves a line route"
    );
    assert_eq!(
        stdio_instance([("tools", true), ("agents", true)])
            .unwrap_err()
            .to_string(),
        "`--stdio`: several configured planes serve a line route: agents, tools"
    );
}

/// An HTTP route is any admitted plane route that is not ROUTE_LINE, ROUTE_RECOVERY or ROUTE_ADMIN
/// (r34 l.3968-3978: line and recovery routes are never mounted on a listener; admin routes mount on
/// the admin router). ROUTE_CATALOG and ROUTE_UPGRADE (an HTTP GET head, §12.27) are HTTP.
#[test]
fn an_http_route_is_any_data_listener_route() {
    use busbar_plugin_abi::plane::{ROUTE_ADMIN, ROUTE_CATALOG, ROUTE_RECOVERY, ROUTE_UPGRADE};
    for flags in [0, ROUTE_CATALOG, ROUTE_UPGRADE] {
        assert!(declares_http_route(&plane(&[flags])), "flags {flags}");
    }
    assert!(!declares_http_route(&plane(&[
        ROUTE_LINE,
        ROUTE_RECOVERY,
        ROUTE_ADMIN
    ])));
    assert!(!declares_http_route(&plane(&[])), "no route, no HTTP");
    assert!(
        declares_http_route(&plane(&[ROUTE_LINE, 0])),
        "a line plane may also serve HTTP"
    );
    let mut store = plane(&[0]);
    store.kind = KindCode::Store;
    assert!(!declares_http_route(&store), "only a plane serves routes");
}
