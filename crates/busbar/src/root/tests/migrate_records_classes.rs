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
        lane: LANE.to_owned(),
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

/// Every class count a native metering row holds, by class: the row holds counts only by class.
fn row_counts(row: &busbar_contract::records::MeteringRow) -> Vec<(String, i128)> {
    let mut out: Vec<(String, i128)> = row
        .usage_units
        .iter()
        .map(|(class, n)| (class.clone(), *n))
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
    let native = super::metering_of(&metering(), &[]).expect("no fixed column holds a count");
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
        lanes: vec![(LANE.to_owned(), Units::default())],
        classes: vec![classes()],
    };
    let ledger = super::ledger_of(&cell, &[]).expect("no fixed column holds a count");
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

/// The plane's `D_LEGACY_CLASS` map as the records step hands it (`LegacyMap::columns`): each 1.5.5
/// count column, by the name the migrator reads it under, and the class it is now. Two columns name
/// one class, so their counts add.
fn declared_map() -> Vec<(&'static str, &'static str)> {
    let [first, second, third, fourth] =
        busbar_migrate::records::units::columns(&Units::default()).map(|(column, _)| column);
    vec![
        (first, "widgets"),
        (second, "gadgets"),
        (third, "widget_points"),
        (fourth, "widget_points"),
    ]
}

/// A 1.5.5 metering row of the fixed layout as the records step reads it: its counts in the four
/// fixed columns (scale 6), no class read by name.
fn fixed_1_5_5_row() -> Metering {
    let mut units = Units {
        requests: 3,
        billable_requests: 3,
        ..Units::default()
    };
    units.tokens_input = 100 * MICRO;
    units.tokens_output = 5 * MICRO;
    units.tokens_cache_read = 7 * MICRO;
    units.tokens_cache_write = 2 * MICRO;
    Metering {
        bucket: "20000".to_owned(),
        key_id: "vk_a".to_owned(),
        provider: "p".to_owned(),
        lane: LANE.to_owned(),
        key_group_at_use: "team".to_owned(),
        pricing_version: "p1".to_owned(),
        units,
        classes: Vec::new(),
    }
}

/// The exact figure of `counts` on the lane at a card pricing the declared classes.
fn declared_spend(counts: &[(String, i128)]) -> i128 {
    let card = RateCard::from_config(
        Some([(
            LANE,
            vec![
                ("widgets", Some(2_000)),
                ("gadgets", Some(8_000)),
                ("widget_points", Some(5_000)),
            ],
        )]),
        0,
    );
    let mut tally = Tally::at_rate_card(&card);
    let counts: Vec<(&str, busbar_kernel_ledger::cost::Count)> = counts
        .iter()
        .map(|(class, n)| {
            let whole_units = u64::try_from(*n / i128::from(MICRO)).expect("whole");
            (class.as_str(), whole(whole_units))
        })
        .collect();
    tally
        .row(LANE, 0, STANDARD_TIER_BP, counts, whole(0))
        .expect("every class is priced");
    tally.exact().expect("no overflow")
}

/// THE ONE-TIME CONVERSION (BREAKING-RELEASE, money): a 1.5.5 fixed-layout metering row becomes a
/// native row that carries every count under the class the plane declared for its column, exactly,
/// in `usage_units`, and holds no fixed count member; what it prices to is what the 1.5.5 columns
/// price to under the plane's map. The native bytes the kernel's encoder writes name no 1.5.5
/// column.
#[test]
fn a_1_5_5_fixed_metering_row_converts_once_to_the_planes_declared_classes() {
    let map = declared_map();
    let native = super::metering_of(&fixed_1_5_5_row(), &map).expect("every column has its class");
    let want = vec![
        ("gadgets".to_owned(), i128::from(5 * MICRO)),
        ("widget_points".to_owned(), i128::from(9 * MICRO)),
        ("widgets".to_owned(), i128::from(100 * MICRO)),
    ];
    assert_eq!(
        row_counts(&native),
        want,
        "each column under its declared class"
    );
    assert_eq!(
        declared_spend(&row_counts(&native)),
        100 * 2_000 * 1_000_000 + 5 * 8_000 * 1_000_000 + 9 * 5_000 * 1_000_000,
        "the converted row prices to what its 1.5.5 columns price to"
    );
    assert_eq!((native.requests, native.billable_requests), (3, 3));
    assert_eq!(
        (
            native.key_group_at_use.as_str(),
            native.pricing_version.as_str()
        ),
        ("team", "p1")
    );

    let rows = busbar_kernel::persistence::import_target::records::ledger::migration_metering(
        20_000, &native,
    )
    .expect("the kernel's encoder takes the converted row");
    let seal = busbar_kernel::seal::lend();
    let record = rows[0].1.expose(&seal);
    let text = String::from_utf8_lossy(record);
    for (column, _) in &map {
        assert!(
            !text.contains(column),
            "the native row names no 1.5.5 column: {text}"
        );
    }
    assert!(text.contains("widgets"), "{text}");

    // The usage ledger converts the same columns to the same classes: both books agree.
    let cell = UsageCell {
        bucket: "vk_a".to_owned(),
        window_start: 1_700_000_040,
        headless: false,
        head: Units {
            requests: 3,
            billable_requests: 3,
            ..Units::default()
        },
        lanes: vec![(LANE.to_owned(), fixed_1_5_5_row().units)],
        classes: Vec::new(),
    };
    let ledger = super::ledger_of(&cell, &map).expect("every column has its class");
    let got: Vec<(String, i128)> = ledger.models[0]
        .usage_units
        .iter()
        .map(|(class, n)| (class.clone(), *n))
        .collect();
    assert_eq!(got, want, "the usage ledger names the same classes");
}

/// A 1.5.5 fixed-layout row with no plane map naming its columns loses no count: it refuses,
/// naming every column that holds a count, and is never converted under a class core picked. (Was:
/// each column under the class core held at its position; BREAKING-RELEASE retires that list.)
#[test]
fn a_1_5_5_fixed_metering_row_never_drops_a_count() {
    let refused = super::metering_of(&fixed_1_5_5_row(), &[])
        .expect_err("no class is declared for any column that holds a count");
    for (column, _) in busbar_migrate::records::units::columns(&fixed_1_5_5_row().units) {
        assert!(
            refused.0.contains(column),
            "`{column}` named: {}",
            refused.0
        );
    }
    assert!(refused.0.contains("D_LEGACY_CLASS"), "{}", refused.0);
    let cell = UsageCell {
        bucket: "vk_a".to_owned(),
        window_start: 1_700_000_040,
        headless: false,
        head: Units::default(),
        lanes: vec![(LANE.to_owned(), fixed_1_5_5_row().units)],
        classes: Vec::new(),
    };
    assert!(
        super::ledger_of(&cell, &[]).is_err(),
        "the usage ledger refuses the same"
    );
}
