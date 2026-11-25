// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.6 growth: the loader accepts every new plane describe item and keeps it as written. A route states
//! its callers only as its caller class (mask 0); core derives its own admission bits from that class.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_ports::plane::route_who;

const POST: u32 = 1 << 2;

fn admission(route: u32, scope: u32, money: u32, callers: u32, walk: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for word in [route, scope, money, callers] {
        body.extend_from_slice(&word.to_le_bytes());
    }
    body.extend_from_slice(walk.as_bytes());
    body
}

/// One data route (mask 0) and its admission (scope walk, money unit, shared callers, walk kind `pool`),
/// without its caller class.
fn route_only(r: &mut Reply) {
    let rec = p::RouteRec {
        route: 1,
        methods: POST,
        flags: 0,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/v1/x").unwrap();
    r.put(t::D_ROUTE_ADMISSION, &admission(1, 2, 2, 1, "pool"))
        .unwrap();
}

/// [`route_only`] and its caller class.
fn route(r: &mut Reply, class: u32) {
    route_only(r);
    r.put_pod(t::D_ROUTE_CALLER, &p::RouteCallerRec { route: 1, class })
        .unwrap();
}

fn describe(r: &Reply) -> Result<PlaneDescribe, DescribeInvalid> {
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

#[test]
fn provider_schema_is_kept_from_the_planes_own_record() {
    let mut reply = Reply::new();
    route(&mut reply, p::CALLER_HOLDER);
    assert!(describe(&reply).unwrap().provider_schema.is_none());

    let schema = r#"{"type":"object","properties":{"mode":{"type":"string"}}}"#;
    reply.put_text(t::D_PROVIDER_SCHEMA, schema).unwrap();
    assert_eq!(
        describe(&reply).unwrap().provider_schema.as_deref(),
        Some(schema)
    );

    reply.put_text(t::D_PROVIDER_SCHEMA, "{}").unwrap();
    assert_eq!(
        describe(&reply).unwrap_err(),
        DescribeInvalid("describe.provider_schema")
    );
}

#[test]
fn every_new_plane_item_is_accepted_and_kept() {
    let mut r = Reply::new();
    route_only(&mut r);
    r.put_text(t::D_ROOT_TERM, "pools").unwrap();
    let mut adopt = Reply::new();
    adopt
        .put_text(t::AR_FROM, "limits.default_max_tokens")
        .unwrap();
    adopt
        .put_text(t::AR_INTO, "limits.default_max_tokens")
        .unwrap();
    r.put(t::D_ADOPTS_ROOT, adopt.as_bytes()).unwrap();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 1,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    r.put_text(t::D_WANT_KEY, "context_window").unwrap();
    r.put_pod_tail(
        t::D_FACT_KEY,
        &p::KeyDeclRec {
            key: 0x300,
            flags: p::FK_TEXT | p::FK_LABEL,
        },
        b"member",
    )
    .unwrap();
    r.put_pod(
        t::D_REFUSAL_ENVELOPE,
        &p::RouteHeaderRec { route: 1, _r: 0 },
    )
    .unwrap();
    r.put_text(t::D_PROJECT_KEY, "system_chars").unwrap();
    r.put_text(t::D_CONTENT_TYPE, "busbar.conversation.v2")
        .unwrap();
    let d = describe(&r).expect("every 1.6 item loads");
    assert_eq!(d.root_term.as_deref(), Some("pools"));
    assert_eq!(
        d.adopts_roots,
        [(
            Box::from("limits.default_max_tokens"),
            Box::from("limits.default_max_tokens")
        )]
    );
    assert_eq!(d.route_callers, [(1, p::CALLER_HOLDER)]);
    // Mask 0 with a stated class: the route carries the core bits its class stands for.
    assert_eq!(d.routes[0].auth, route_who::PRINCIPAL);
    assert_eq!(d.want_keys, [Box::from("context_window")]);
    assert_eq!(
        d.fact_keys,
        [(0x300, p::FK_TEXT | p::FK_LABEL, Box::from("member"))]
    );
    assert_eq!(d.refusal_envelope_routes, [1]);
    assert_eq!(d.project_keys, [Box::from("system_chars")]);
    assert_eq!(d.content_type.as_deref(), Some("busbar.conversation.v2"));
}

#[test]
fn a_caller_class_stands_for_its_core_bits() {
    // A data route that judges nothing (scope none, money none, shared callers): SIGNED is the
    // unbilled signed-ingress path here (a billed SIGNED route is the principal: see the upgrade test).
    for (class, mask) in [
        (p::CALLER_HOLDER, route_who::PRINCIPAL),
        (p::CALLER_ANYONE, route_who::OPTIONAL),
        (p::CALLER_SIGNED, route_who::SIGNED_INGRESS),
        (p::CALLER_PUBLIC, route_who::PUBLIC),
    ] {
        let mut r = Reply::new();
        let rec = p::RouteRec {
            route: 1,
            methods: POST,
            flags: 0,
            auth: 0,
        };
        r.put_pod_tail(t::D_ROUTE, &rec, b"/v1/x").unwrap();
        r.put(t::D_ROUTE_ADMISSION, &admission(1, 1, 1, 1, ""))
            .unwrap();
        r.put_pod(t::D_ROUTE_CALLER, &p::RouteCallerRec { route: 1, class })
            .unwrap();
        assert_eq!(
            describe(&r).expect("loads").routes[0].auth,
            mask,
            "class {class}"
        );
    }
}

#[test]
fn a_bad_or_unrouted_growth_item_is_refused() {
    // Mask 0 and no caller class: who may call is unstated.
    let mut r = Reply::new();
    route_only(&mut r);
    assert_eq!(
        describe(&r).unwrap_err(),
        DescribeInvalid("describe.route_caller")
    );
    // A nonzero mask, even beside a class: the retired mask is refused, never read.
    let mut r = Reply::new();
    let rec = p::RouteRec {
        route: 1,
        methods: POST,
        flags: 0,
        auth: route_who::PRINCIPAL,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/v1/x").unwrap();
    r.put(t::D_ROUTE_ADMISSION, &admission(1, 2, 2, 1, "pool"))
        .unwrap();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 1,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    assert_eq!(
        describe(&r).unwrap_err(),
        DescribeInvalid("describe.route.auth")
    );
    // A class for no declared route.
    let mut r = Reply::new();
    route(&mut r, p::CALLER_HOLDER);
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 9,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    assert_eq!(
        describe(&r).unwrap_err(),
        DescribeInvalid("describe.route_caller")
    );
    // A second class for one route.
    let mut r = Reply::new();
    route(&mut r, p::CALLER_HOLDER);
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 1,
            class: p::CALLER_ANYONE,
        },
    )
    .unwrap();
    assert_eq!(
        describe(&r).unwrap_err(),
        DescribeInvalid("describe.route_caller")
    );
    // An unknown class (4 is CALLER_PUBLIC; 0 and 5 name none).
    for class in [0, p::CALLER_PUBLIC + 1] {
        let mut r = Reply::new();
        route(&mut r, class);
        assert_eq!(
            describe(&r).unwrap_err(),
            DescribeInvalid("describe.route_caller"),
            "class {class}"
        );
    }
    // Two root terms, and a term outside the grammar.
    for terms in [&["pools", "tools"][..], &["Pools"][..]] {
        let mut r = Reply::new();
        route(&mut r, p::CALLER_HOLDER);
        for term in terms {
            r.put_text(t::D_ROOT_TERM, term).unwrap();
        }
        assert_eq!(
            describe(&r).unwrap_err(),
            DescribeInvalid("describe.root_term")
        );
    }
    // A fact key outside the plane fact range.
    let mut r = Reply::new();
    route(&mut r, p::CALLER_HOLDER);
    r.put_pod_tail(
        t::D_FACT_KEY,
        &p::KeyDeclRec {
            key: 0x200,
            flags: 0,
        },
        b"model",
    )
    .unwrap();
    assert_eq!(
        describe(&r).unwrap_err(),
        DescribeInvalid("describe.fact_key")
    );
    // An envelope for no declared route.
    let mut r = Reply::new();
    route(&mut r, p::CALLER_HOLDER);
    r.put_pod(
        t::D_REFUSAL_ENVELOPE,
        &p::RouteHeaderRec { route: 2, _r: 0 },
    )
    .unwrap();
    assert_eq!(
        describe(&r).unwrap_err(),
        DescribeInvalid("describe.refusal_envelope")
    );
}

#[test]
fn legacy_classes_and_group_paths_are_accepted_and_kept() {
    let mut r = Reply::new();
    route(&mut r, p::CALLER_HOLDER);
    let class = p::UsageClassRec {
        unit: p::UNIT_COUNT,
        flags: 0,
        expected_units: f64::NAN,
    };
    r.put_pod_tail(t::D_USAGE_CLASS, &class, b"stuff").unwrap();
    let mut legacy = Reply::new();
    legacy.put_text(t::LG_FROM, "stuff_count").unwrap();
    legacy.put_text(t::LG_CLASS, "stuff").unwrap();
    r.put(t::D_LEGACY_CLASS, legacy.as_bytes()).unwrap();
    r.put_text(t::D_GROUP_PATH, "/groups/*").unwrap();
    let d = describe(&r).expect("loads");
    assert_eq!(
        d.legacy_classes,
        [(Box::from("stuff_count"), Box::from("stuff"))]
    );
    assert_eq!(d.group_paths, [Box::from("/groups/*")]);
}

#[test]
fn a_legacy_name_for_an_undeclared_class_or_a_bad_group_path_is_refused() {
    let mut r = Reply::new();
    route(&mut r, p::CALLER_HOLDER);
    let mut legacy = Reply::new();
    legacy.put_text(t::LG_FROM, "stuff_count").unwrap();
    legacy.put_text(t::LG_CLASS, "stuff").unwrap();
    r.put(t::D_LEGACY_CLASS, legacy.as_bytes()).unwrap();
    assert_eq!(
        describe(&r).unwrap_err(),
        DescribeInvalid("describe.legacy_class")
    );
    for paths in [
        &["/groups"][..],
        &["/*/x/*"][..],
        &[""][..],
        &["/groups/*", "/groups/*"][..],
        &["/*", "/groups/*"][..],
    ] {
        let mut r = Reply::new();
        route(&mut r, p::CALLER_HOLDER);
        for path in paths {
            r.put_text(t::D_GROUP_PATH, path).unwrap();
        }
        assert_eq!(
            describe(&r).unwrap_err(),
            DescribeInvalid("describe.group_path"),
            "{paths:?}"
        );
    }
}

/// A signed-sender upgrade route on which money moves (a telephony door: GET upgrade, the walk, a unit),
/// mask 0 and class SIGNED: loads, because the bound auth instances yield the principal the unit is
/// billed to. The old signed-ingress bit alone could not carry money and is not what SIGNED means.
#[test]
fn a_signed_billed_upgrade_route_with_mask_zero_loads() {
    const GET: u32 = 1;
    let mut r = Reply::new();
    let rec = p::RouteRec {
        route: 5,
        methods: GET,
        flags: p::ROUTE_UPGRADE,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/x/{call_id}").unwrap();
    r.put(t::D_ROUTE_ADMISSION, &admission(5, 2, 2, 1, "stuff_kind"))
        .unwrap();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 5,
            class: p::CALLER_SIGNED,
        },
    )
    .unwrap();
    let d = describe(&r).expect("a signed, billed upgrade route loads");
    assert_eq!(d.routes[0].auth, route_who::PRINCIPAL);
    assert_eq!(d.route_callers, [(5, p::CALLER_SIGNED)]);
    // The same route with every other class: HOLDER loads too, ANYONE cannot carry money.
    let mut r2 = Reply::new();
    r2.put_pod_tail(t::D_ROUTE, &rec, b"/x/{call_id}").unwrap();
    r2.put(t::D_ROUTE_ADMISSION, &admission(5, 2, 2, 1, "stuff_kind"))
        .unwrap();
    r2.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 5,
            class: p::CALLER_ANYONE,
        },
    )
    .unwrap();
    assert_eq!(
        describe(&r2).unwrap_err(),
        DescribeInvalid("describe.route_admission")
    );
}

/// A plane's record attributes (FK_CORE_SERVED, FK_CORE_NAMED) load as declared: text core fills,
/// one key per source. A key naming both sources, a fill without FK_TEXT, a fill that is also a
/// label the plane states, and a second key for one source each refuse describe.
#[test]
fn record_attribute_fact_keys_load_once_per_source() {
    let facts = |keys: &[(u32, u32, &[u8])]| {
        let mut r = Reply::new();
        route(&mut r, p::CALLER_HOLDER);
        for &(key, flags, name) in keys {
            r.put_pod_tail(t::D_FACT_KEY, &p::KeyDeclRec { key, flags }, name)
                .unwrap();
        }
        describe(&r)
    };
    let served = p::FK_TEXT | p::FK_CORE_SERVED;
    let named = p::FK_TEXT | p::FK_CORE_NAMED;
    let d = facts(&[
        (0x300, p::FK_TEXT | p::FK_LABEL, &b"ingress"[..]),
        (0x302, served, &b"model"[..]),
        (0x303, named, &b"pool"[..]),
    ])
    .expect("record attributes load");
    assert_eq!(
        d.fact_keys,
        [
            (0x300, p::FK_TEXT | p::FK_LABEL, Box::from("ingress")),
            (0x302, served, Box::from("model")),
            (0x303, named, Box::from("pool")),
        ]
    );
    for refused in [
        vec![(0x302, served | p::FK_CORE_NAMED, &b"model"[..])],
        vec![(0x302, p::FK_CORE_SERVED, &b"model"[..])],
        vec![(0x302, served | p::FK_LABEL, &b"model"[..])],
        vec![
            (0x302, served, &b"model"[..]),
            (0x303, served, &b"member"[..]),
        ],
        vec![(0x302, p::FK_TEXT | 16, &b"model"[..])],
    ] {
        assert_eq!(
            facts(&refused).unwrap_err(),
            DescribeInvalid("describe.fact_key"),
            "{refused:?}"
        );
    }
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 2.4): a plane states the type of its output document
/// once, as a content document name; core keeps it, so an output gate can be attached where it serves.
/// The number is the frozen ABI value of `D_OUTPUT_CONTENT_TYPE`.
#[test]
fn output_gate_describe_states_the_output_document_type_once() {
    const D_OUTPUT_CONTENT_TYPE: u16 = 0x01B5;
    let stated = |names: &[&str]| {
        let mut r = Reply::new();
        route(&mut r, p::CALLER_HOLDER);
        for name in names {
            r.put_text(D_OUTPUT_CONTENT_TYPE, name).unwrap();
        }
        describe(&r)
    };
    let d = stated(&["busbar.output.v1"]).expect("a plane may state its output document type");
    assert_eq!(
        format!("{d:?}").matches("busbar.output.v1").count(),
        1,
        "the stated output type is kept as written"
    );
    for refused in [
        &["busbar.output.v1", "busbar.output.v2"][..],
        &[""],
        &["Output"],
        &["busbar output"],
    ] {
        assert_eq!(
            stated(refused).unwrap_err(),
            DescribeInvalid("describe.output_content_type"),
            "{refused:?}"
        );
    }
    // A describe written without it still loads, and states no output.
    let mut r = Reply::new();
    route(&mut r, p::CALLER_HOLDER);
    assert!(!format!("{:?}", describe(&r).expect("loads")).contains("busbar.output"));
}

/// The D_ROUTE_ADMISSION body layout is a cross-repo contract (planes pin the same bytes): four little-endian
/// u32 words (route, scope, money, callers) then the walk kind as UTF-8. Written out literally here, not built
/// by [`admission`], so a change of layout fails this test. A body shorter than the four words is refused.
#[test]
fn a_route_admission_body_is_pinned_and_a_short_one_is_refused() {
    const BODY: [u8; 20] = [
        7, 0, 0, 0, // route 7
        2, 0, 0, 0, // scope: walk
        2, 0, 0, 0, // money: unit
        1, 0, 0, 0, // callers: shared
        b'p', b'o', b'o', b'l', // walk kind
    ];
    let route = p::RouteRec {
        route: 7,
        methods: POST,
        flags: 0,
        auth: 0,
    };
    let mut r = Reply::new();
    r.put_pod_tail(t::D_ROUTE, &route, b"/v1/x").unwrap();
    r.put(t::D_ROUTE_ADMISSION, &BODY).unwrap();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 7,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    let d = describe(&r).expect("the pinned admission body loads");
    let a = &d.route_admissions[0];
    assert_eq!(
        (a.route, a.scope, a.money, a.callers, &*a.walk_kind),
        (7, 2, 2, 1, "pool")
    );

    let mut short = Reply::new();
    short.put_pod_tail(t::D_ROUTE, &route, b"/v1/x").unwrap();
    short.put(t::D_ROUTE_ADMISSION, &BODY[..15]).unwrap();
    assert_eq!(
        describe(&short).unwrap_err(),
        DescribeInvalid("describe.route_admission")
    );
}

/// MET-05 (designer 2 point 5): a plane declares at most 64 D_PROJECT_KEY items, judged at describe (so at
/// check, before any request), so one answer's PROJECT_FIELDs total at most 64 x 1,024 bytes and are held as
/// one bit each.
#[test]
fn a_plane_declares_at_most_64_projection_keys() {
    let mut r = Reply::new();
    route(&mut r, p::CALLER_HOLDER);
    for at in 0..64 {
        r.put_text(t::D_PROJECT_KEY, &format!("key_{at}")).unwrap();
    }
    assert_eq!(describe(&r).expect("64 keys load").project_keys.len(), 64);
    r.put_text(t::D_PROJECT_KEY, "key_64").unwrap();
    assert_eq!(
        describe(&r).err(),
        Some(DescribeInvalid("describe.project_key"))
    );
}
