// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! INTERFACE-MOVE row 10 (RULING, lane 1A money, 24 Nov 20:5x) on what an admitted image declared:
//! a present card naming a lane must price each price-REQUIRED class the image declared, and may
//! leave a price-OPTIONAL one unpriced (it is then free).

use std::collections::BTreeMap;

use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

use super::{judge_owner, PlaneUnits};
use crate::config::RateEntryCfg;

fn meters() -> PlaneUnits {
    PlaneUnits {
        instance: "meters".to_owned(),
        section: "meters".to_owned(),
        classes: vec!["calls".to_owned(), "bytes".to_owned(), "pings".to_owned()],
        price_optional: vec!["bytes".to_owned()],
        legacy: false,
    }
}

fn card(entry: &str) -> BTreeMap<String, RateEntryCfg> {
    [(
        format!("meters{PLANE_LANE_SEP}a"),
        busbar_contract::yaml::from_str(entry).expect("an entry parses"),
    )]
    .into()
}

#[test]
fn an_optional_class_left_unpriced_is_not_refused() {
    let mut errors = Vec::new();
    judge_owner(
        &meters(),
        "meters",
        false,
        &card("units: { calls: 1, pings: 1 }"),
        &[],
        &mut errors,
    );
    assert!(
        errors.is_empty(),
        "an unpriced optional class is free: {errors:?}"
    );
}

/// Designer 1A review 21:51 r1 (one judge per fact) changed this expectation: a lane the card
/// NAMES that leaves a price-required class unpriced is `judge_plane_rate_card`'s one BUSBAR-3118
/// line, so this judge says nothing of it; a configured lane the present card leaves out is still
/// refused here, naming the price-required classes alone, while no `judge_plane_rate_card` row
/// judged this plane (`judged` false; when one did, that lane is its one line: r5, 22:12).
#[test]
fn a_required_class_left_unpriced_is_refused_naming_only_the_required_class() {
    let mut errors = Vec::new();
    judge_owner(
        &meters(),
        "meters",
        false,
        &card("units: { calls: 1 }"),
        &[],
        &mut errors,
    );
    assert!(
        errors.is_empty(),
        "a named lane is judge_plane_rate_card's, never judged twice: {errors:?}"
    );

    judge_owner(
        &meters(),
        "meters",
        false,
        &card("units: { calls: 1 }"),
        &[format!("meters{PLANE_LANE_SEP}b")],
        &mut errors,
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with("BUSBAR-3118: ")
            && errors[0].contains(
                "meters.rate_card['b'] is missing, so it prices none of class(es) calls, pings,"
            ),
        "the required classes alone are named: {errors:?}"
    );
}
