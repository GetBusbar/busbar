// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One grant grammar (ONE-PATH step 3, Approve): core owns no scope kind. Every kind a key may be
//! granted is declared by the plane that walks or selects it, and a kind belongs to the one image
//! that declares it, `pool` exactly like any other.

use super::{contested_kind, KindClaim};

/// Two images that both declare the walk kind `pool` contest it, as two images declaring any
/// other kind do: a grant `allowed_pools` must mean one plane's resources, never two.
#[test]
fn a_walk_kind_pool_declared_by_two_images_is_contested() {
    let first: [Box<str>; 1] = ["pool".into()];
    let second: [Box<str>; 1] = ["pool".into()];
    let claims = [
        KindClaim {
            image: "image-a",
            kinds: &first,
        },
        KindClaim {
            image: "image-b",
            kinds: &second,
        },
    ];
    assert_eq!(
        contested_kind(&claims),
        Some(("pool", "image-a", "image-b")),
        "`pool` is a plane-declared kind: two owners are refused like any contested kind"
    );
}

/// The same rule, word for word, for a kind core never heard of: the grammar has no exemption.
#[test]
fn every_kind_is_judged_by_the_same_rule() {
    for kind in ["pool", "mcp_server", "agent", "some_future_kind"] {
        let first: [Box<str>; 1] = [kind.into()];
        let second: [Box<str>; 1] = [kind.into()];
        let claims = [
            KindClaim {
                image: "image-a",
                kinds: &first,
            },
            KindClaim {
                image: "image-b",
                kinds: &second,
            },
        ];
        assert_eq!(
            contested_kind(&claims),
            Some((kind, "image-a", "image-b")),
            "{kind}"
        );
    }
}

/// The grant key is built only as `allowed_` + the declaring plane's root term: a plane whose root
/// term is `zeta` declaring a kind core never heard of (`zed`) is judged by `allowed_zeta`, read
/// like every other kind, and never by the kind with an `s` appended (`allowed_zeds`); and the
/// authz files of this package name no kind of their own.
#[test]
fn grant_key_has_no_literal() {
    crate::plane_grants::grant::declare_root_term("zeta", ["zed"]);
    let mut binding = crate::config::RoleBindingCfg::default();
    binding
        .plane_grants
        .insert("allowed_zeta".to_owned(), vec!["z1".to_owned()]);
    assert_eq!(
        binding.kind_grant("zed"),
        Some(&["z1".to_owned()][..]),
        "kind `zed` is granted by `allowed_zeta`"
    );
    let mut misspelt = crate::config::RoleBindingCfg::default();
    misspelt
        .plane_grants
        .insert("allowed_zeds".to_owned(), vec!["z1".to_owned()]);
    assert_eq!(
        misspelt.kind_grant("zed"),
        None,
        "`allowed_zeds` is not the grant name of kind `zed`"
    );
    assert_eq!(
        binding.kind_grant("other"),
        None,
        "an absent field states no list"
    );

    // The word is assembled so this file does not hold it either.
    let word = ["po", "ol"].concat();
    for (file, text) in [
        ("auth/route_record.rs", include_str!("../route_record.rs")),
        (
            "plane_driver/port_routes.rs",
            include_str!("../../plane_driver/port_routes.rs"),
        ),
        (
            "governance/mint_policy.rs",
            include_str!("../../governance/mint_policy.rs"),
        ),
        (
            "governance/selected_policy.rs",
            include_str!("../../governance/selected_policy.rs"),
        ),
        (
            "governance/selected_resource.rs",
            include_str!("../../governance/selected_resource.rs"),
        ),
        (
            "cold/governance/runtime.rs",
            include_str!("../../cold/governance/runtime.rs"),
        ),
        (
            "cold/governance/state.rs",
            include_str!("../../cold/governance/state.rs"),
        ),
    ] {
        let hits: Vec<(usize, &str)> = text
            .lines()
            .enumerate()
            .filter(|(_, line)| line.to_ascii_lowercase().contains(&word))
            .map(|(index, line)| (index + 1, line))
            .collect();
        assert!(hits.is_empty(), "{file} names a kind of its own: {hits:?}");
    }
}

/// One image may state a kind on as many of its own routes as it likes.
#[test]
fn one_image_restating_its_own_kind_is_not_contested() {
    let routes: [Box<str>; 2] = ["pool".into(), "pool".into()];
    let claims = [
        KindClaim {
            image: "image-a",
            kinds: &routes,
        },
        KindClaim {
            image: "image-a",
            kinds: &routes,
        },
    ];
    assert_eq!(contested_kind(&claims), None);
}
