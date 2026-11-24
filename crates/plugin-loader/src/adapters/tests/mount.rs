// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_MOUNT (D6): the path below core's `public_url` at which a plane instance is one protected resource.
//! The loader keeps it as written and refuses a second one and one off the grammar: the resource core binds
//! the instance's routes to is `<public_url><mount>`, so a mount no normalisation leaves alone, or one that
//! is not a path, names no resource a token can carry.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};

const BAD: DescribeInvalid = DescribeInvalid("describe.mount");

/// One declared data route, caller class HOLDER, with its admission (scope walk, money unit,
/// shared callers).
fn route(r: &mut Reply) {
    let rec = p::RouteRec {
        route: 1,
        methods: 1 << 2,
        flags: 0,
        auth: 0,
    };
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 1,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    r.put_pod_tail(t::D_ROUTE, &rec, b"/plane-a/{*rest}")
        .unwrap();
    let mut admission = Vec::new();
    for word in [1u32, 2, 2, 1] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"agent");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
}

fn describe(mounts: &[&str]) -> Result<PlaneDescribe, DescribeInvalid> {
    let mut r = Reply::new();
    route(&mut r);
    for mount in mounts {
        r.put(t::D_MOUNT, mount.as_bytes()).unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

#[test]
fn a_stated_mount_is_kept_as_written() {
    let longest = format!("/{}", "a".repeat(127));
    for mount in ["/plane-a", "/v1/agents", "/A-b_c.d~e", longest.as_str()] {
        assert_eq!(
            describe(&[mount])
                .expect("the mount loads")
                .mount
                .as_deref(),
            Some(mount)
        );
    }
}

#[test]
fn a_describe_without_a_mount_loads_with_none() {
    assert_eq!(describe(&[]).unwrap().mount, None);
}

#[test]
fn a_second_mount_is_refused() {
    assert_eq!(describe(&["/plane-a", "/plane-b"]).unwrap_err(), BAD);
    assert_eq!(describe(&["/plane-a", "/plane-a"]).unwrap_err(), BAD);
}

#[test]
fn a_mount_off_the_grammar_is_refused() {
    let too_long = format!("/{}", "a".repeat(128));
    for mount in [
        "",
        "/",
        "plane-a",
        "/plane-a/",
        "//plane-a",
        "/plane-a//x",
        "/./plane-a",
        "/plane-a/..",
        "/plane-a?x=1",
        "/plane-a#f",
        "/plane a",
        "/plane%32a",
        "/{mount}",
        "/ä",
        too_long.as_str(),
    ] {
        assert_eq!(describe(&[mount]).unwrap_err(), BAD, "{mount:?}");
    }
}
