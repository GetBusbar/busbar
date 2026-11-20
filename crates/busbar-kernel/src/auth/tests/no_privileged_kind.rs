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
