// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ABI-BATCH-1: no two plane describe items share a number. Cards that each take "the next free number"
//! on their own branch (D_ROUTE_CHARGES, D_MOUNT and D_HEAD_SPAN all took 0x01AD) collide once merged;
//! `kind!` checks the range and the retired list but not uniqueness, and the loader's describe `match`
//! then reads only the first arm of a shared number. This test is the gate.
//!
//! The table names every describe-range constant in `plane::tag`, nested items included. It cannot be
//! forgotten: `plane::tag::LIST` is emitted by `kind!` from the tags block itself, and the table must
//! hold exactly the describe-range values of that list.

use crate::plane;

/// Describe items: 0x0180..=0x01FF and 0x4000..=0x4FFF (interface revision D.2).
fn is_describe(tag: u16) -> bool {
    (0x0180..=0x01FF).contains(&tag) || (0x4000..=0x4FFF).contains(&tag)
}

/// Every plane describe-range tag, top-level and nested, by name. A new describe item adds its row.
fn plane_describe_tags() -> Vec<(&'static str, u16)> {
    use plane::tag as p;
    vec![
        ("D_ROUTE", p::D_ROUTE),
        ("D_PROVIDER_PROTOCOL", p::D_PROVIDER_PROTOCOL),
        ("D_PROTOCOL_AUTH", p::D_PROTOCOL_AUTH),
        ("D_TICK_S", p::D_TICK_S),
        ("D_USAGE_CLASS", p::D_USAGE_CLASS),
        ("D_ATTEMPT_CLASS", p::D_ATTEMPT_CLASS),
        ("D_PROVIDER_SCHEMA", p::D_PROVIDER_SCHEMA),
        ("D_ADMIN_OPENAPI", p::D_ADMIN_OPENAPI),
        ("D_ROUTE_RESOURCES", p::D_ROUTE_RESOURCES),
        ("D_ROUTE_ADMISSION", p::D_ROUTE_ADMISSION),
        ("D_SESSION_CEILING_S", p::D_SESSION_CEILING_S),
        ("D_CHECKED_KIND", p::D_CHECKED_KIND),
        ("D_PUBLIC_URL_PATH", p::D_PUBLIC_URL_PATH),
        ("D_CALLER_UPSTREAMS_PATH", p::D_CALLER_UPSTREAMS_PATH),
        ("D_UPSTREAM_PATH", p::D_UPSTREAM_PATH),
        ("D_ROOT_TERM", p::D_ROOT_TERM),
        ("D_ADOPTS_ROOT", p::D_ADOPTS_ROOT),
        ("AR_FROM", p::AR_FROM),
        ("AR_INTO", p::AR_INTO),
        ("D_ROUTE_CALLER", p::D_ROUTE_CALLER),
        ("D_WANT_KEY", p::D_WANT_KEY),
        ("D_FACT_KEY", p::D_FACT_KEY),
        ("D_REFUSAL_ENVELOPE", p::D_REFUSAL_ENVELOPE),
        ("D_PROJECT_KEY", p::D_PROJECT_KEY),
        ("D_CONTENT_TYPE", p::D_CONTENT_TYPE),
        ("D_LEGACY_CLASS", p::D_LEGACY_CLASS),
        ("LG_FROM", p::LG_FROM),
        ("LG_CLASS", p::LG_CLASS),
        ("D_ROUTE_SPAN", p::D_ROUTE_SPAN),
        ("D_RETAIN_MAX", p::D_RETAIN_MAX),
        ("D_ROUTE_CHARGES", p::D_ROUTE_CHARGES),
        ("D_MOUNT", p::D_MOUNT),
        ("D_OUTPUT_CONTENT_TYPE", p::D_OUTPUT_CONTENT_TYPE),
        ("D_ROUTE_EMPTY_WALK", p::D_ROUTE_EMPTY_WALK),
        (
            "D_REGISTRATION_DEFAULT_PROTOCOL",
            p::D_REGISTRATION_DEFAULT_PROTOCOL,
        ),
        ("D_METRIC_LABEL", p::D_METRIC_LABEL),
        ("ML_SLOT", p::ML_SLOT),
        ("ML_WORD", p::ML_WORD),
        ("D_UNIT_SUM", p::D_UNIT_SUM),
        ("D_ROUTE_MEDIA", p::D_ROUTE_MEDIA),
        ("D_HEAD_READ", p::D_HEAD_READ),
        ("D_ROUTE_ISSUES", p::D_ROUTE_ISSUES),
        ("D_UPSTREAM_CARRIER", p::D_UPSTREAM_CARRIER),
        ("D_HEAD_SPAN", p::D_HEAD_SPAN),
        ("HS_FIELD", p::HS_FIELD),
        ("HS_PREFIX", p::HS_PREFIX),
        ("HS_SPAN", p::HS_SPAN),
        ("HS_ROUTE", p::HS_ROUTE),
        ("D_REQUIRES_SECTION", p::D_REQUIRES_SECTION),
        ("D_GROUP_PATH", p::D_GROUP_PATH),
        ("D_ENDING", p::D_ENDING),
        ("D_ROUTE_AUTH_PATH", p::D_ROUTE_AUTH_PATH),
        // A call record (the PUSH_TARGET intent and its answer), numbered in this range by the interface move's
        // tag table (designs/INTERFACE-MOVE.md row 9): listed so the range stays unique.
        ("PUSH_TARGET", p::PUSH_TARGET),
    ]
}

/// The table is the whole describe range of the kind's own LIST: same count, same values. A describe
/// constant added to `plane.rs` without a row here fails this, before uniqueness is even read.
#[test]
fn the_plane_describe_table_is_every_describe_tag() {
    let table = plane_describe_tags();
    for &(name, tag) in &table {
        assert!(
            is_describe(tag),
            "plane::{name} {tag:#06x} is a describe item"
        );
    }
    let mut listed: Vec<u16> = plane::tag::LIST
        .iter()
        .copied()
        .filter(|&t| is_describe(t))
        .collect();
    let mut tabled: Vec<u16> = table.iter().map(|&(_, t)| t).collect();
    assert_eq!(
        tabled.len(),
        listed.len(),
        "the table names every plane describe tag (plane::tag::LIST): add the new item's row"
    );
    listed.sort();
    tabled.sort();
    assert_eq!(
        tabled, listed,
        "the table's values are the kind's describe tags"
    );
}

/// No two plane describe items, nested ones included, share a number.
#[test]
fn no_two_plane_describe_items_share_a_number() {
    let table = plane_describe_tags();
    let mut clashes = Vec::new();
    for (i, &(a, ta)) in table.iter().enumerate() {
        for &(b, tb) in &table[i + 1..] {
            if ta == tb {
                clashes.push(format!("{a} and {b} both {ta:#06x}"));
            }
        }
    }
    assert!(
        clashes.is_empty(),
        "plane describe items share a number: {}",
        clashes.join("; ")
    );
}

/// No two plane tags at all (call records and describe items) share a number: the whole declared LIST.
#[test]
fn no_two_plane_tags_share_a_number() {
    let mut seen: Vec<u16> = plane::tag::LIST.to_vec();
    seen.sort();
    let dupes: Vec<String> = seen
        .windows(2)
        .filter(|w| w[0] == w[1])
        .map(|w| format!("{:#06x}", w[0]))
        .collect();
    assert!(dupes.is_empty(), "plane tags declared twice: {dupes:?}");
}

/// Every secret describe-range tag, by name. A new secret describe item adds its row.
#[test]
fn the_secret_describe_table_is_every_describe_tag_and_unique() {
    use crate::secret::tag as s;
    let mut table = vec![
        ("D_SUGAR", s::D_SUGAR),
        ("D_REF_SCHEMA", s::D_REF_SCHEMA),
        ("D_RESOLVES_OFFLINE", s::D_RESOLVES_OFFLINE),
    ];
    let mut listed: Vec<u16> = s::LIST
        .iter()
        .copied()
        .filter(|&t| is_describe(t))
        .collect();
    let mut tabled: Vec<u16> = table.iter().map(|&(_, t)| t).collect();
    listed.sort();
    tabled.sort();
    assert_eq!(tabled, listed, "the table is every secret describe tag");
    table.sort_by_key(|&(_, t)| t);
    assert!(
        table.windows(2).all(|w| w[0].1 != w[1].1),
        "no two secret describe items share a number"
    );
}
