// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A MIGRATED 1.5.5 LEDGER KEEPS ITS EXACT SPEND (ARCH-E09, money). A legacy row read by name
//! carries its counts by the plane's declared classes (the plane's `D_LEGACY_CLASS` map); the seam
//! must write every one of them into the native record, never a fixed token field left at zero.

use busbar_kernel_ledger::cost::{whole, RateCard, Tally, STANDARD_TIER_BP};
use busbar_migrate::records::{Metering, Units, UsageCell};

/// Scale-6 counts (whole units x 10^6), as the records step reads them.
const MICRO: u64 = 1_000_000;

/// The plane's lane for the row (qualified by its root term, as `run_with` names it).
const LANE: &str = "xyz\u{1f}gpt";

/// The row's counts by declared class: two the plane maps from 1.5.5 token columns and one open.
fn classes() -> Vec<(String, u64)> {
    vec![
        ("input".to_owned(), 100 * MICRO),
        ("output".to_owned(), 20 * MICRO),
        ("search_units".to_owned(), 3 * MICRO),
    ]
}

/// A legacy metering row read by name: its counts are in `classes`, its fixed fields zero.
fn metering() -> Metering {
    Metering {
        bucket: "20000".to_owned(),
        key_id: "vk_a".to_owned(),
        provider: "p".to_owned(),
        model: LANE.to_owned(),
        key_group_at_use: String::new(),
        pricing_version: String::new(),
        units: Units {
            requests: 5,
            billable_requests: 4,
            ..Units::default()
        },
        classes: classes(),
    }
}

/// The card both sides are priced at: every class at its own exact rate.
fn card() -> RateCard {
    RateCard::from_config(
        Some([(
            LANE,
            vec![
                ("input", Some(2_000)),
                ("output", Some(8_000)),
                ("search_units", Some(5_000)),
            ],
        )]),
        0,
    )
}

/// The exact figure of `(class, scale-6 count)` pairs on the lane.
fn spend(counts: &[(String, i128)]) -> i128 {
    let card = card();
    let mut tally = Tally::at_rate_card(&card);
    let counts: Vec<(&str, busbar_kernel_ledger::cost::Count)> = counts
        .iter()
        .map(|(class, n)| {
            let micros = i128::try_from(*n).expect("a count");
            let whole_units = u64::try_from(micros / i128::from(MICRO)).expect("whole");
            (class.as_str(), whole(whole_units))
        })
        .collect();
    tally
        .row(LANE, 0, STANDARD_TIER_BP, counts, whole(0))
        .expect("every class is priced");
    tally.exact().expect("no overflow")
}

/// Every class count a native metering row holds, by class (fixed token fields by their unit).
fn row_counts(row: &busbar_contract::records::MeteringRow) -> Vec<(String, i128)> {
    use busbar_contract::records::{UNIT_CACHE_READ, UNIT_CACHE_WRITE, UNIT_INPUT, UNIT_OUTPUT};
    let mut out: Vec<(String, i128)> = [
        (UNIT_INPUT, row.tokens_input),
        (UNIT_OUTPUT, row.tokens_output),
        (UNIT_CACHE_READ, row.tokens_cache_read),
        (UNIT_CACHE_WRITE, row.tokens_cache_write),
    ]
    .into_iter()
    .filter(|(_, n)| *n != 0)
    .map(|(class, n)| (class.to_owned(), n))
    .chain(row.usage_units.iter().map(|(class, n)| (class.clone(), *n)))
    .collect();
    out.sort();
    out
}

#[test]
fn a_migrated_legacy_metering_row_keeps_its_exact_spend() {
    let source: Vec<(String, i128)> = {
        let mut s: Vec<_> = classes()
            .into_iter()
            .map(|(class, n)| (class, i128::from(n)))
            .collect();
        s.sort();
        s
    };
    let native = super::metering_of(&metering());
    assert_eq!(
        row_counts(&native),
        source,
        "every class count is carried exactly"
    );
    assert_eq!(spend(&row_counts(&native)), spend(&source));
    assert_eq!(
        spend(&source),
        100 * 2_000 * 1_000_000 + 20 * 8_000 * 1_000_000 + 3 * 5_000 * 1_000_000
    );
    assert_eq!((native.requests, native.billable_requests), (5, 4));
}

#[test]
fn a_migrated_legacy_usage_cell_keeps_every_class_count() {
    let cell = UsageCell {
        bucket: "vk_a".to_owned(),
        window_start: 1_700_000_040,
        headless: false,
        head: Units {
            requests: 5,
            billable_requests: 4,
            ..Units::default()
        },
        models: vec![(LANE.to_owned(), Units::default())],
        classes: vec![classes()],
    };
    let ledger = super::ledger_of(&cell);
    let got: Vec<(String, i128)> = ledger.models[0]
        .usage_units
        .iter()
        .map(|(class, n)| (class.clone(), *n))
        .collect();
    let mut want: Vec<(String, i128)> = classes()
        .into_iter()
        .map(|(class, n)| (class, i128::from(n)))
        .collect();
    want.sort();
    assert_eq!(got, want, "every class count is carried exactly");
}
