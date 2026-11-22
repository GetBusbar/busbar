// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-INTERFACE M3: `ladder::run` over a plugin whose bag is `v=<n>;<payload>` and whose rungs 2 and 3
//! lead to current format 4 (oldest 2). A bag at each rung reaches current; a newer marker refuses NEWER; one
//! below the oldest refuses naming it; a current bag returns nothing to write.

use busbar_plugin_abi as abi;

use abi::fail::{Fail, refused};
use abi::ladder::{Rung, run};
use abi::types::Status;

/// The marker: `v=<n>;` at the head; no marker is format 0; anything else is the plugin's own refusal.
fn marker(bag: &[u8]) -> Result<u32, Fail> {
    let Some(rest) = bag.strip_prefix(b"v=") else {
        return Ok(0);
    };
    let end = rest.iter().position(|&b| b == b';').ok_or_else(|| {
        Fail::refused_because(refused::R_VERSION, "the settings marker is not closed")
    })?;
    std::str::from_utf8(&rest[..end])
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| {
            Fail::refused_because(refused::R_VERSION, "the settings marker is not a number")
        })
}

/// Rewrites the marker to `to` and appends `tag` to the payload.
fn bump(bag: &[u8], to: u32, tag: &str) -> Vec<u8> {
    let at = bag.iter().position(|&b| b == b';').expect("a marker") + 1;
    let mut out = format!("v={to};").into_bytes();
    out.extend_from_slice(&bag[at..]);
    out.extend_from_slice(tag.as_bytes());
    out
}

fn two_to_three(bag: &[u8]) -> Result<Vec<u8>, Fail> {
    Ok(bump(bag, 3, "+2"))
}
fn three_to_four(bag: &[u8]) -> Result<Vec<u8>, Fail> {
    Ok(bump(bag, 4, "+3"))
}
fn stuck(bag: &[u8]) -> Result<Vec<u8>, Fail> {
    Ok(bag.to_vec())
}

const RUNGS: &[Rung] = &[
    Rung {
        from: 2,
        step: two_to_three,
    },
    Rung {
        from: 3,
        step: three_to_four,
    },
];

#[test]
fn a_bag_at_each_rung_reaches_current() {
    let from_two = run(b"v=2;x", marker, RUNGS).expect("converts");
    assert_eq!(from_two.as_deref(), Some(&b"v=4;x+2+3"[..]));
    let from_three = run(b"v=3;x", marker, RUNGS).expect("converts");
    assert_eq!(from_three.as_deref(), Some(&b"v=4;x+3"[..]));
}

#[test]
fn a_current_bag_writes_nothing() {
    assert_eq!(run(b"v=4;x", marker, RUNGS).expect("current"), None);
}

#[test]
fn a_newer_marker_refuses_newer() {
    let fail = run(b"v=5;x", marker, RUNGS).expect_err("newer");
    assert_eq!(fail.status(), Status::REFUSED);
    assert_eq!(fail.code(), refused::R_VERSION);
    assert!(fail.text().starts_with("NEWER"), "{}", fail.text());
}

#[test]
fn a_marker_below_the_oldest_refuses_with_the_route() {
    for bag in [&b"v=1;x"[..], &b"plain"[..]] {
        let fail = run(bag, marker, RUNGS).expect_err("older than the oldest");
        assert_eq!(fail.status(), Status::REFUSED);
        assert_eq!(fail.code(), refused::R_VERSION);
        assert!(!fail.text().starts_with("NEWER"), "{}", fail.text());
        assert!(fail.text().contains("format 2"), "{}", fail.text());
        assert!(
            fail.text()
                .contains("install the plugin version that still reads")
        );
    }
}

#[test]
fn the_markers_own_refusal_passes_through() {
    let fail = run(b"v=x;", marker, RUNGS).expect_err("unreadable");
    assert_eq!(fail.text(), "the settings marker is not a number");
}

#[test]
fn a_rung_that_does_not_advance_is_a_plugin_fault() {
    let rungs = [Rung {
        from: 0,
        step: stuck,
    }];
    let fail = run(b"plain", marker, &rungs).expect_err("stuck");
    assert_eq!(fail.status(), Status::FAILED);
}
