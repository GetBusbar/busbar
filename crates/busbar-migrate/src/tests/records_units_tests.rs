// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 rows as `(lane, unit, count)`: lanes qualified, counts exact, nothing dropped.

use super::*;

const MAP: [(&str, &str); 4] = [
    ("tokens_input", "in"),
    ("tokens_output", "out"),
    ("tokens_cache_read", "in"),
    ("tokens_cache_write", "w"),
];

fn legacy() -> LegacyColumns<'static> {
    LegacyColumns {
        term: "xyz",
        columns: &MAP,
    }
}

#[test]
fn a_lane_is_qualified_once() {
    let once = qualified("xyz", "m");
    assert_eq!(once, format!("xyz{PLANE_LANE_SEP}m"));
    assert_eq!(qualified("other", &once), once);
}

#[test]
fn columns_summed_into_one_unit_add_exactly_and_zero_columns_are_absent() {
    let row = of_units(
        "m",
        &Units {
            requests: 2,
            billable_requests: 1,
            tokens_input: 5,
            tokens_output: 0,
            tokens_cache_read: 7,
            tokens_cache_write: 1,
        },
        &legacy(),
    )
    .unwrap();
    assert_eq!(row.units, [("in".to_owned(), 12), ("w".to_owned(), 1)]);
    assert_eq!((row.requests, row.billable_requests), (2, 1));
}

#[test]
fn an_overflowing_sum_is_bounds_never_a_wrap() {
    let refusal = of_units(
        "m",
        &Units {
            tokens_input: u64::MAX,
            tokens_cache_read: 1,
            ..Units::default()
        },
        &legacy(),
    )
    .unwrap_err();
    assert_eq!(refusal.word(), "BOUNDS");
}

#[test]
fn an_undeclared_column_is_refused_and_named_whatever_its_count() {
    let map = [("tokens_input", "in")];
    let only = LegacyColumns {
        term: "xyz",
        columns: &map,
    };
    for count in [0, 3] {
        let refusal = of_units(
            "m",
            &Units {
                tokens_input: 1,
                tokens_output: count,
                ..Units::default()
            },
            &only,
        )
        .unwrap_err();
        assert_eq!(refusal.word(), "UNKNOWN");
        assert!(refusal.to_string().contains("`tokens_output`"), "{refusal}");
    }
}
