// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::json;

fn unit(lane: &str, input: i128) -> ExactUsageDelta {
    let mut delta = ExactUsageDelta::default();
    delta.unit(lane, "input", input);
    delta
}
fn input(delta: &ExactUsageDelta, lane: &str) -> i128 {
    delta
        .lanes
        .iter()
        .find(|row| row.lane == lane)
        .and_then(|row| row.usage_units.get("input"))
        .copied()
        .unwrap_or(0)
}

#[test]
fn net_positive_aggregate_does_not_hide_a_dependent_negative_era() {
    let era_a = RawRateEra::entry(10, EntryId([1; 12]));
    let era_b = RawRateEra::entry(10, EntryId([2; 12]));
    let a = era_lane(era_a, "model");
    let b = era_lane(era_b, "model");
    let mut dated = unit(&a, -3);
    dated.merge(&unit(&b, 5));
    let mut remaining = SegmentedUsage::of(&unit("model", 2), &dated).unwrap();
    let capacity = SegmentedUsage::of(&unit("model", 7), &unit(&a, 7)).unwrap();
    let held = remaining.take_negatives(Some(&capacity));
    let (held_plain, held_dated) = held.deltas();
    assert_eq!(input(&held_plain, "model"), -3);
    assert_eq!(input(&held_dated, &a), -3);
    let (send_plain, send_dated) = remaining.deltas();
    assert_eq!(input(&send_plain, "model"), 5);
    assert_eq!(input(&send_dated, &b), 5);
    assert_eq!(input(&send_dated, &a), 0);
}

#[test]
fn recovery_capacity_keeps_known_days_and_the_undated_remainder_disjoint() {
    let raw = RawRateEra::legacy(0);
    let first = BudgetEra::at(raw, 0);
    let second = BudgetEra::at(raw, SECS_PER_DAY);
    let dated = |cohort, count| {
        let mut delta = unit(&cohort_lane(cohort, "model"), count);
        delta.unit(
            &cohort_tag(cohort),
            ERA_FEE_UNIT,
            count.signum() * 1_000_000,
        );
        delta
    };
    let plain = |count: i128| ExactUsageDelta {
        billable_requests: count.signum(),
        ..unit("model", count)
    };
    let positive = plain(i128::MAX);
    let negative = plain(-i128::MAX);
    let mut refund = SegmentedUsage::of(&negative, &dated(first, -i128::MAX)).unwrap();
    for other in [dated(second, i128::MAX), ExactUsageDelta::default()] {
        let capacity = SegmentedUsage::of(&positive, &other).unwrap();
        assert!(refund.take_negatives(Some(&capacity)).is_zero());
    }
    let matched = SegmentedUsage::of(&positive, &dated(first, i128::MAX)).unwrap();
    let (sent_plain, sent_dated) = refund.take_negatives(Some(&matched)).chunk();
    assert_eq!(ExactUsageDelta::from_signed(&sent_plain), negative);
    assert_eq!(
        input(
            &ExactUsageDelta::from_signed(&sent_dated),
            &cohort_lane(first, "model")
        ),
        -i128::MAX
    );
    assert_eq!(
        sent_dated
            .lanes
            .iter()
            .find(|row| row.lane == cohort_tag(first))
            .unwrap()
            .usage_units[ERA_FEE_UNIT],
        -1_000_000
    );
    assert!(refund.is_zero());
}

#[test]
fn a_counted_unnamed_lane_keeps_its_source_day_in_custody() {
    let name = cohort_lane(BudgetEra::at(RawRateEra::legacy(0), 0), "");
    let plain = unit("", 1);
    let dated = unit(&name, 1);
    let (sent_plain, sent_dated) = SegmentedUsage::of(&plain, &dated).unwrap().chunk();
    assert_eq!(ExactUsageDelta::from_signed(&sent_plain), plain);
    assert_eq!(ExactUsageDelta::from_signed(&sent_dated), dated);
}

#[test]
fn signed_wire_chunks_preserve_era_cancellation_above_i64() {
    let a = era_lane(RawRateEra::legacy(1), "model");
    let b = era_lane(RawRateEra::legacy(2), "model");
    let mut plain = unit("model", 2);
    let mut dated = unit(&a, -i128::from(i64::MAX) - 7);
    dated.merge(&unit(&b, i128::from(i64::MAX) + 9));
    let mut posted_plain = ExactUsageDelta::default();
    let mut posted_dated = ExactUsageDelta::default();
    for _ in 0..3 {
        if plain.is_zero() && dated.is_zero() {
            break;
        }
        let (chunk_plain, chunk_dated) = SegmentedUsage::of(&plain, &dated).unwrap().chunk();
        let raw_plain = ExactUsageDelta::from_signed(&chunk_plain);
        let raw_dated = ExactUsageDelta::from_signed(&chunk_dated);
        assert_eq!(
            input(&raw_plain, "model"),
            input(&raw_dated, &a) + input(&raw_dated, &b)
        );
        plain.subtract(&chunk_plain);
        dated.subtract(&chunk_dated);
        posted_plain.merge(&raw_plain);
        posted_dated.merge(&raw_dated);
    }
    assert!(plain.is_zero() && dated.is_zero());
    assert_eq!(input(&posted_plain, "model"), 2);
    assert_eq!(input(&posted_dated, &a), -i128::from(i64::MAX) - 7);
    assert_eq!(input(&posted_dated, &b), i128::from(i64::MAX) + 9);
}

#[test]
fn signed_wire_preserves_full_range_and_acknowledges_minimum() {
    for count in [i128::MIN, i128::MAX] {
        let mut debt = unit("model", count);
        let signed = debt.clone().signed().expect("full signed Count fits wire");
        assert_eq!(signed.lanes[0].usage_units["input"], count);
        debt.subtract(&signed);
        assert!(debt.is_zero());
    }
}

#[test]
fn full_range_era_segments_stay_paired_in_one_operation() {
    let era = era_lane(RawRateEra::legacy(1), "model");
    for count in [i128::MIN, i128::MAX] {
        let plain = unit("model", count);
        let dated = unit(&era, count);
        let (sent_plain, sent_dated) = SegmentedUsage::of(&plain, &dated).unwrap().chunk();
        assert_eq!(sent_plain.lanes[0].usage_units["input"], count);
        assert_eq!(sent_dated.lanes[0].usage_units["input"], count);
    }
}

#[test]
fn custody_json_preserves_full_signed_counts_through_origin_value_rewrite() {
    let delta = ExactUsageDelta {
        requests: i128::MAX,
        billable_requests: i128::MIN,
        ..unit("model", i128::MAX)
    };
    let encoded = json::to_vec(&delta).unwrap();
    let value: json::Value = json::parse_value(&encoded).unwrap();
    assert_eq!(value["requests"], i128::MAX.to_string());
    assert_eq!(value["billable_requests"], i128::MIN.to_string());
    let decoded: ExactUsageDelta = json::from_value(&value).unwrap();
    assert_eq!(decoded, delta);
}

fn fee(day: Option<u64>) -> UsageSegment {
    UsageSegment::Fee(
        day.map(|day| cohort_tag(BudgetEra::at(RawRateEra::legacy(0), day * SECS_PER_DAY))),
    )
}
fn units(lane: &str, unit: &str, day: Option<u64>) -> UsageSegment {
    UsageSegment::Unit {
        lane: lane.into(),
        unit: unit.into(),
        era: day.map(|day| cohort_tag(BudgetEra::at(RawRateEra::legacy(0), day * SECS_PER_DAY))),
    }
}
fn segments(rows: &[(UsageSegment, i128)]) -> SegmentedUsage {
    SegmentedUsage(rows.iter().cloned().collect())
}
fn at(usage: &SegmentedUsage, segment: &UsageSegment) -> i128 {
    usage.0.get(segment).copied().unwrap_or(0)
}

#[test]
fn dated_refunds_of_two_days_share_one_undated_capacity_without_double_use() {
    let capacity = segments(&[(fee(None), 5)]);
    let mut refund = segments(&[(fee(Some(1)), -3), (fee(Some(2)), -4)]);
    let held = refund.take_negatives_with_undated_cover(&capacity);
    assert_eq!(at(&held, &fee(Some(1))) + at(&held, &fee(Some(2))), -5);
    assert_eq!(at(&held, &fee(Some(1))), -3);
    assert_eq!(at(&held, &fee(Some(2))), -2);
    assert_eq!(at(&held, &fee(None)), 0, "held debt keeps its own day");
    assert_eq!(at(&refund, &fee(Some(1))), 0);
    assert_eq!(at(&refund, &fee(Some(2))), -2, "the rest is released");
    assert_eq!(
        at(&capacity, &fee(None)),
        5,
        "the capacity itself is not changed"
    );
}

#[test]
fn dated_capacity_holds_its_own_day_before_undated_capacity_and_never_the_reverse() {
    // Own day first: the undated negative still finds its undated capacity.
    let capacity = segments(&[(fee(Some(1)), 3), (fee(None), 2)]);
    let mut refund = segments(&[(fee(Some(1)), -3), (fee(None), -2)]);
    let held = refund.take_negatives_with_undated_cover(&capacity);
    assert_eq!(at(&held, &fee(Some(1))), -3);
    assert_eq!(at(&held, &fee(None)), -2);
    assert!(refund.is_zero());
    // An undated negative is served before any dated fallback.
    let capacity = segments(&[(fee(None), 2)]);
    let mut refund = segments(&[(fee(Some(1)), -2), (fee(None), -2)]);
    let held = refund.take_negatives_with_undated_cover(&capacity);
    assert_eq!(at(&held, &fee(None)), -2);
    assert_eq!(at(&held, &fee(Some(1))), 0);
    assert_eq!(at(&refund, &fee(Some(1))), -2);
    // Dated capacity never holds an undated negative, nor another day's negative.
    let capacity = segments(&[(fee(Some(1)), 5)]);
    let mut refund = segments(&[(fee(None), -2), (fee(Some(2)), -2)]);
    assert!(refund
        .take_negatives_with_undated_cover(&capacity)
        .is_zero());
    assert_eq!(at(&refund, &fee(None)), -2);
    assert_eq!(at(&refund, &fee(Some(2))), -2);
}

#[test]
fn dated_unit_refund_falls_back_only_to_undated_capacity_of_the_same_lane_and_unit() {
    let capacity = segments(&[
        (units("model", "input", Some(1)), 1),
        (units("model", "input", None), 3),
        (units("model", "output", None), 10),
        (units("other", "input", None), 10),
        (fee(None), 10),
    ]);
    let mut refund = segments(&[(units("model", "input", Some(1)), -6)]);
    let held = refund.take_negatives_with_undated_cover(&capacity);
    assert_eq!(at(&held, &units("model", "input", Some(1))), -4);
    assert_eq!(at(&refund, &units("model", "input", Some(1))), -2);
    // Without cover the general matcher keeps segments disjoint, as before.
    let mut exact = segments(&[(units("model", "input", Some(1)), -6)]);
    assert_eq!(
        at(
            &exact.take_negatives(Some(&capacity)),
            &units("model", "input", Some(1))
        ),
        -1
    );
}

#[test]
fn undated_cover_holds_the_oldest_day_first_in_numeric_not_text_order() {
    // Day tags are text: day 2 (":172800:") sorts before day 1 (":86400:"), and day 10
    // (":864000:") between them. The short undated cover must serve the OLDEST day first, after
    // the undated refund itself, whatever order the tags sort in.
    let capacity = segments(&[(fee(None), 6), (units("model", "input", None), 4)]);
    let mut refund = segments(&[
        (fee(None), -1),
        (fee(Some(10)), -2),
        (fee(Some(2)), -4),
        (fee(Some(1)), -3),
        (units("model", "input", Some(2)), -3),
        (units("model", "input", Some(1)), -3),
    ]);
    let held = refund.take_negatives_with_undated_cover(&capacity);
    assert_eq!(
        at(&held, &fee(None)),
        -1,
        "the undated refund is served first"
    );
    assert_eq!(at(&held, &fee(Some(1))), -3, "then the oldest day, in full");
    assert_eq!(
        at(&held, &fee(Some(2))),
        -2,
        "then the next day, from what is left"
    );
    assert_eq!(
        at(&held, &fee(Some(10))),
        0,
        "the newest day finds no cover"
    );
    assert_eq!(at(&held, &units("model", "input", Some(1))), -3);
    assert_eq!(at(&held, &units("model", "input", Some(2))), -1);
    assert_eq!(at(&refund, &fee(Some(1))), 0);
    assert_eq!(at(&refund, &fee(Some(2))), -2);
    assert_eq!(at(&refund, &fee(Some(10))), -2);
    assert_eq!(at(&refund, &units("model", "input", Some(1))), 0);
    assert_eq!(at(&refund, &units("model", "input", Some(2))), -2);
}
