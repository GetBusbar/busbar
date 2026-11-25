// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from governance/tests/exact_debt_recovery_math_tests.rs (deleted whole at D3; parity
//! row math:90, `a_counted_unnamed_lane_keeps_its_source_day_in_custody`).
//!
//! The source asserted, on the custody chunk: a COUNTED unit on the unnamed lane `""` (one
//! `input`), dated by its source day (`cohort_lane(BudgetEra::at(legacy(0), 0), "")`), is sent
//! with BOTH its plain count (`unit("", 1)`) and its dated day (the dated row, that day's cohort)
//! exactly as given: nothing dropped for the empty lane, nothing moved off its day.
//!
//! The same money on the cold path: the tail carries the unnamed-lane unit under that day's
//! cohort tag; ONE `MoneyWriter::tick` of a fresh node commits it; the one reader
//! (`read_bucket` -> `NodeRows::sum` -> `checked_total`, then `usage_ledger`) reads back the
//! plain view (every era summed) and the dated view (that day alone), each with the count on the
//! unnamed lane, and the undated cohort empty. Count-free unnamed lanes (no row at all) are
//! ported_laneless.rs's; this is the counted case it does not cover.

use std::collections::BTreeMap;

use super::ported_support::*;
use crate::governance::batch::{MoneyTail, Segment};
use crate::governance::{cohort_tag, BudgetEra};
use crate::off_path::governance::persistence::node_cells::{usage_ledger, Counter};
use busbar_contract::count::COUNT_SCALE;
use busbar_contract::records::{LaneTokens, UsageLedger};
use busbar_kernel_ledger::cost::RawRateEra;

/// The source day of the source test: legacy era 0, arrived on UTC day 0 (a DATED cohort, not
/// the undated legacy-zero one).
fn day_zero() -> String {
    cohort_tag(BudgetEra::at(RawRateEra::legacy(0), 0))
}

#[tokio::test]
async fn a_counted_unnamed_lane_count_keeps_its_dated_day() {
    let day = day_zero();
    let counted = cell(
        BUCKET,
        Segment::Unit {
            lane: String::new(),
            unit: "input".into(),
            era: Some(day.clone()),
        },
    );
    let tail = tail_of(&[(counted, 1)]);

    // The tail carries it as given, through its stored encoding.
    let mut bytes = Vec::new();
    tail.encode_into(&mut bytes).expect("encodes");
    assert_eq!(MoneyTail::decode(&bytes).expect("decodes"), tail);

    // One tick of the real writer commits it as this node's own rows.
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 21).await;
    assert_eq!(node.flush(&[tail]).await.unwrap(), Flushed::Applied);

    // THE ONE READER: exactly the dated unnamed-lane row, its count, its day.
    let held = stored(&store, BUCKET).await;
    let row = usage_at(
        BUCKET,
        WINDOW,
        "",
        Counter::Unit("input".into()),
        Some(day.clone()),
    );
    assert_eq!(
        held,
        BTreeMap::from([(row.clone(), 1)]),
        "the counted unnamed-lane count is kept on its source day"
    );
    assert_eq!(laneless(&held), vec![row], "a counted unnamed lane is kept");

    let on_the_lane = UsageLedger {
        requests: 0,
        billable_requests: 0,
        lanes: vec![LaneTokens {
            scale: COUNT_SCALE,
            lane: String::new(),
            usage_units: BTreeMap::from([("input".to_string(), 1)]),
        }],
    };
    assert_eq!(
        usage_ledger(&held, None).unwrap(),
        on_the_lane,
        "the plain view keeps the count"
    );
    assert_eq!(
        usage_ledger(&held, Some(day.as_str())).unwrap(),
        on_the_lane,
        "the dated view keeps the count on its source day"
    );
    assert_eq!(
        usage_ledger(&held, Some("")).unwrap(),
        UsageLedger::default(),
        "nothing is moved to the undated cohort"
    );
}
