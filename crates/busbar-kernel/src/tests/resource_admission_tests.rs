// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DES-NATIVE-ROUTE-CLASSES test 1 (#462): an empty selection never admits a key.

use std::num::NonZeroU64;

use busbar_contract::kinds::codes::KindCode;

use super::*;

fn key(allowed_scopes: Option<Vec<ScopeRef>>) -> VirtualKey {
    VirtualKey {
        id: "payer".into(),
        enabled: true,
        allowed_scopes,
        ..Default::default()
    }
}

/// Built in-module: `select` refuses zero tuples, so only a private construction reaches
/// `scope_allowed` with nothing selected.
fn empty_selection() -> SelectedResources {
    selection(&[])
}

/// A selection of exactly `selected` (`(kind, item)` tuples), built in-module as above.
fn selection(selected: &[(&str, &str)]) -> SelectedResources {
    let caller = Caller::for_test(Arc::from("plane/test"), KindCode::Plane);
    let inventory = Arc::new(ResourceInventory {
        instance: caller.incarnation().clone(),
        namespace: Arc::clone(caller.namespace()),
        epoch: 7,
        scopes: BTreeSet::from([("pool".to_owned(), "a".to_owned())]),
        descriptors: BTreeMap::new(),
    });
    SelectedResources {
        inventory,
        request: Arc::new(FrozenRequest::new(
            InvocationId::from_request_id(NonZeroU64::new(1).unwrap()),
            3,
            "POST".into(),
            "/requests".into(),
            "".into(),
            vec![],
            b"request".to_vec(),
        )),
        scopes: selected
            .iter()
            .map(|(kind, item)| ((*kind).to_owned(), (*item).to_owned()))
            .collect(),
    }
}

#[test]
fn an_empty_selection_admits_no_key() {
    let selected = empty_selection();
    for allowed in [Some(vec![ScopeRef::of("pool", "a")]), Some(vec![]), None] {
        assert!(
            !selected.scope_allowed(&key(allowed.clone())),
            "an empty selection admitted a key with allowed_scopes {allowed:?}"
        );
    }
}

/// The grant a key states when it is minted with `allowed_<term>: list`: one stated scope per kind
/// the plane whose root term is `term` declares, per listed item (the admin mint's lift).
fn minted(
    planes: &[(&'static str, &'static [&'static str])],
    field: &str,
    list: &[&str],
) -> VirtualKey {
    let kinds = crate::plane_grants::grant::grant_kinds_in(planes.iter().copied(), field)
        .expect("the field names a declared plane");
    let plane = kinds
        .iter()
        .flat_map(|kind| {
            list.iter().map(move |item| ScopeRef {
                kind: (*kind).to_owned(),
                value: (*item).to_owned(),
            })
        })
        .collect();
    key(Some(plane))
}

/// CF8-WILDCARD: a selection is judged by the one Approve rule (`plane_grants::grant`), as the
/// walk and ENTITLE are. `allowed_<term>: ["*"]` admits every selected item of every kind that term
/// owns, and nothing of any other kind; a key that states no grant list admits nothing (deny by
/// default); `*` beside a name grants nothing of that kind.
#[test]
fn a_wildcard_plane_grant_admits_every_selected_item_of_its_terms_kinds_and_nothing_else() {
    let planes: &[(&str, &[&str])] = &[
        ("grid", &["grid_server", "grid_tool"]),
        ("feeds", &["feed"]),
    ];
    let every = minted(planes, "allowed_grid", &["*"]);
    for owned in [
        &[("grid_server", "fs")][..],
        &[("grid_tool", "fs_read_file")],
        &[("grid_server", "fs"), ("grid_tool", "fs_read_file")],
        &[
            ("grid_server", "db"),
            ("grid_tool", "db_query"),
            ("grid_tool", "db_write"),
        ],
    ] {
        assert!(
            selection(owned).scope_allowed(&every),
            "allowed_grid [\"*\"] refused a selection of its own kinds: {owned:?}"
        );
    }
    for outside in [
        &[("feed", "fs")][..],
        &[("pool", "fs")],
        &[("grid_server", "fs"), ("feed", "fs")],
    ] {
        assert!(
            !selection(outside).scope_allowed(&every),
            "allowed_grid [\"*\"] admitted a kind its term does not own: {outside:?}"
        );
    }

    let named = minted(planes, "allowed_grid", &["fs", "fs_read_file"]);
    assert!(
        selection(&[("grid_server", "fs"), ("grid_tool", "fs_read_file")]).scope_allowed(&named)
    );
    assert!(!selection(&[("grid_tool", "fs_write_file")]).scope_allowed(&named));

    let mixed = minted(planes, "allowed_grid", &["*", "fs"]);
    assert!(
        !selection(&[("grid_server", "fs")]).scope_allowed(&mixed),
        "`*` beside a name grants nothing of the kind"
    );
    assert!(
        !selection(&[("grid_server", "fs")]).scope_allowed(&key(None)),
        "a key that states no grant list reaches nothing"
    );
    let mut admin = every.clone();
    admin.admin = Some(busbar_contract::records::AdminGrant {
        scope: "full".into(),
        verbs: vec![],
    });
    assert!(
        !selection(&[("grid_server", "fs")]).scope_allowed(&admin),
        "an admin credential holds no data-plane grant"
    );
}

/// The one configured upstream and member every forward below resolves to.
fn shared_upstreams_and_targets() -> (
    Arc<dyn Upstreams>,
    crate::plane_driver::port_egress::Targets,
) {
    let upstream = Arc::new(UpstreamDef {
        resource: None,
        name: "shared".into(),
        allow_private: false,
        insecure_transport: None,
        url: Some("https://example.invalid/".into()),
        command: None,
        tls: crate::upstreams::UpstreamTls {
            pin_spki: vec![],
            client_identity: None,
            trust: None,
        },
        auth: None,
    });
    let upstreams: Arc<dyn Upstreams> =
        Arc::new(crate::upstreams::ConfiguredUpstreams::from_definitions(
            BTreeMap::from([("shared".into(), upstream)]),
        ));
    let targets: crate::plane_driver::port_egress::Targets = Arc::new(|pool, member| {
        if pool != "chat" || member != "plane/test\u{1f}shared" {
            return None;
        }
        let mut target = crate::plane_driver::port_egress::MemberTarget::bare();
        target.registered_upstream = Some("shared".into());
        Some(target)
    });
    (upstreams, targets)
}

/// One valid forward; `descriptor` is its distinct, non-zero id.
fn forward(descriptor: u32) -> ForwardFact {
    ForwardFact {
        descriptor,
        member_set: "chat".into(),
        member: "plane/test\u{1f}shared".into(),
        upstream: "shared".into(),
        wire_format: "".into(),
        wire_name: "".into(),
        method: "POST".into(),
        target: "/generate".into(),
    }
}

/// A `pool` fact naming `value`, carrying forwards with descriptors `ids`.
fn fact(value: &str, ids: std::ops::RangeInclusive<u32>) -> ResourceFact {
    ResourceFact {
        scope: ScopeRef {
            kind: "pool".into(),
            value: value.into(),
        },
        forwards: ids.map(forward).collect(),
    }
}

fn inventory_of(facts: Vec<ResourceFact>) -> Result<Arc<ResourceInventory>, ResourceError> {
    let caller = Caller::for_test(Arc::from("plane/test"), KindCode::Plane);
    let (upstreams, targets) = shared_upstreams_and_targets();
    ResourceInventory::build(
        &caller,
        7,
        vec!["pool".into()],
        facts,
        upstreams,
        targets,
        usize::MAX,
    )
}

/// MAX_RESOURCES (65_536): an inventory of exactly 65_536 valid, distinct forward descriptors is
/// admitted; one more distinct, otherwise valid descriptor is refused with `Limit`, whether it
/// rides in the same fact or in another one.
#[test]
fn an_inventory_admits_max_resources_descriptors_and_refuses_one_more() {
    assert_eq!(MAX_RESOURCES, 65_536);
    let n = u32::try_from(MAX_RESOURCES).unwrap();
    let at = inventory_of(vec![fact("a", 1..=n)]).expect("65536 descriptors are admitted");
    assert!(at.descriptor(n).is_some(), "the 65536th descriptor is held");
    assert_eq!(
        inventory_of(vec![fact("a", 1..=n + 1)]).unwrap_err(),
        ResourceError::Limit,
        "65537 forwards in one fact are refused"
    );
    assert_eq!(
        inventory_of(vec![fact("a", 1..=n), fact("b", n + 1..=n + 1)]).unwrap_err(),
        ResourceError::Limit,
        "a 65537th descriptor in another fact is refused"
    );
    // The extra fact is valid by itself: only the total refuses it.
    assert!(inventory_of(vec![fact("a", 1..=n - 1), fact("b", n..=n)]).is_ok());
}

// ---- published bounds (F3-SOURCES signoff bindings) ----

/// One upstream `a`, and an inventory over `kinds` kinds (`k0`, `k1`, ...) with `facts` (each in kind `k0`).
fn built(kinds: usize, facts: Vec<ResourceFact>) -> Result<Arc<ResourceInventory>, ResourceError> {
    use crate::upstreams::{ConfiguredUpstreams, UpstreamTls};
    let definition = Arc::new(UpstreamDef {
        name: "a".into(),
        resource: None,
        allow_private: false,
        insecure_transport: None,
        url: Some("https://upstream.example".into()),
        command: None,
        tls: UpstreamTls {
            pin_spki: vec![],
            client_identity: None,
            trust: None,
        },
        auth: None,
    });
    let table = Arc::new(ConfiguredUpstreams::from_definitions(
        [definition]
            .iter()
            .map(|d| (d.name.clone(), d.clone()))
            .collect(),
    ));
    ResourceInventory::build(
        &Caller::for_test(Arc::from("seat"), KindCode::Plane),
        7,
        (0..kinds).map(|n| format!("k{n}").into()).collect(),
        facts,
        Arc::clone(&table) as Arc<dyn Upstreams>,
        crate::plane_driver::port_egress::upstream_targets("seat", table),
        1 << 30,
    )
}

/// A fact for scope `k0:<value>` whose one forward is descriptor `descriptor`.
fn limit_fact(value: &str, descriptor: u32) -> ResourceFact {
    ResourceFact {
        scope: ScopeRef::of("k0", value),
        forwards: vec![ForwardFact {
            descriptor,
            member_set: "seat".into(),
            member: format!("seat{}a", crate::governance::PLANE_LANE_SEP).into(),
            upstream: "a".into(),
            wire_format: "".into(),
            wire_name: "".into(),
            method: "POST".into(),
            target: "/generate".into(),
        }],
    }
}

#[test]
fn an_inventory_declares_eight_kinds_and_a_ninth_is_over_the_limit() {
    assert_eq!(MAX_KINDS, 8);
    assert!(
        built(8, vec![limit_fact("a", 1)]).is_ok(),
        "8 kinds are declared"
    );
    assert!(
        matches!(
            built(9, vec![limit_fact("a", 1)]),
            Err(ResourceError::Limit)
        ),
        "a 9th kind is over the limit"
    );
}

#[test]
fn an_inventory_holds_65536_resources_and_65537_is_over_the_limit() {
    assert_eq!(MAX_RESOURCES, 65_536);
    let facts = |count: u32| -> Vec<ResourceFact> {
        (1..=count)
            .map(|n| limit_fact(&format!("v{n}"), n))
            .collect()
    };
    assert!(
        built(1, facts(65_536)).is_ok(),
        "65,536 resources are admitted"
    );
    assert!(
        matches!(built(1, facts(65_537)), Err(ResourceError::Limit)),
        "a 65,537th resource is over the limit"
    );
}

#[test]
fn a_resource_value_of_256_bytes_is_valid_and_257_is_refused() {
    assert_eq!(MAX_VALUE, 256);
    assert!(valid_value(&"v".repeat(256)));
    assert!(!valid_value(&"v".repeat(257)));
    assert!(
        built(1, vec![limit_fact(&"v".repeat(256), 1)]).is_ok(),
        "a scope value of 256 bytes is admitted"
    );
    assert!(
        matches!(
            built(1, vec![limit_fact(&"v".repeat(257), 1)]),
            Err(ResourceError::Value)
        ),
        "a scope value of 257 bytes is refused"
    );
}
