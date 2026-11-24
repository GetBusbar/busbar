// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::time::Duration;

use busbar_kernel_egress::ports::{DestinationId, StatedLabels};

use super::{LabelBound, WalkTelemetry};

const A: DestinationId = DestinationId::new(0);
const B: DestinationId = DestinationId::new(1);

/// The sum of the real recorder's samples of `family` that carry every one of `labels`.
pub(crate) fn scraped(family: &str, labels: &[(&str, &str)]) -> f64 {
    crate::snapshot::snapshot()
        .expect("the actual host recorder is installed")
        .iter()
        .flat_map(|f| &f.samples)
        .filter(|sample| sample.name == family)
        .filter(|sample| {
            labels
                .iter()
                .all(|(name, value)| sample.labels.iter().any(|(n, v)| n == name && v == value))
        })
        .filter_map(|sample| sample.value.parse::<f64>().ok())
        .sum()
}

#[test]
fn the_counters_label_a_member_by_name() {
    let t = WalkTelemetry::new([(A, "first".to_string())]);
    assert_eq!(t.lane(A), "first");
    assert_eq!(t.lane(B), "", "a member the seal did not name");
}

#[test]
fn a_label_outside_the_bound_falls_back_and_counts_its_refusal() {
    crate::test_hooks::bind_metric_words_plane();
    crate::snapshot::init_for_test(Duration::from_secs(60));
    let attempts = crate::telemetry::UPSTREAM_ATTEMPTS_TOTAL;
    let refused = crate::snapshot::PLUGIN_LABEL_REFUSED_TOTAL;
    let bound = LabelBound {
        reach: [(
            "walked-red-arm".to_string(),
            // (pool words: the walk's entry names, as no pool label is configured; entries)
            (
                std::collections::BTreeSet::from(["entry-red-arm".to_string()]),
                std::collections::BTreeSet::from(["entry-red-arm".to_string()]),
            ),
        )]
        .into_iter()
        .collect(),
        vocabulary: std::collections::BTreeSet::from(["declared-word".to_string()]),
    };
    let t = WalkTelemetry {
        bound,
        ..WalkTelemetry::new([(A, "own-red-arm".to_string())])
    };
    let stated = |pool: &str, lane: &str| StatedLabels {
        member_set: Some(pool.to_string()),
        lane: Some(lane.to_string()),
    };

    let before = scraped(refused, &[]);
    t.upstream_attempt_stated(
        "walked-red-arm",
        A,
        Some(&stated("entry-red-arm", "undeclared-word")),
    );
    assert!(
        scraped(refused, &[]) > before,
        "an undeclared lane word is counted refused"
    );
    assert!(
        scraped(
            attempts,
            &[("pool", "entry-red-arm"), ("lane", "own-red-arm")]
        ) >= 1.0,
        "its lane fell back to the walk's own, its reachable pool was taken: {:?}",
        crate::snapshot::snapshot()
    );
    assert_eq!(
        scraped(attempts, &[("lane", "undeclared-word")]),
        0.0,
        "the undeclared word was never emitted"
    );

    let before = scraped(refused, &[]);
    t.upstream_failure_stated(
        "walked-red-arm",
        A,
        "transient_upstream",
        Some(&stated("unreachable-pool", "declared-word")),
    );
    assert!(
        scraped(refused, &[]) > before,
        "an unreachable pool is refused"
    );
    assert!(
        scraped(
            crate::telemetry::UPSTREAM_FAILURES_TOTAL,
            &[("pool", "walked-red-arm"), ("lane", "declared-word")]
        ) >= 1.0,
        "its pool fell back to the walk's own, its declared lane word was taken"
    );

    let before = scraped(refused, &[]);
    t.upstream_attempt_stated(
        "walked-red-arm",
        A,
        Some(&stated("entry-red-arm", "declared-word")),
    );
    assert_eq!(
        scraped(refused, &[]),
        before,
        "words within the bound refuse nothing"
    );
}

/// OWED-095 G:27 (cut-root/TESTS.tsv:482, v1.5.5 `queue_depth_counts_waiters_from_overlapping_egress_generations`):
/// an apply while waiters are parked leaves two egress generations, each with its own copy of the pool,
/// each reporting through its own `WalkTelemetry`. The node's one depth for the pool (what `/stats` and
/// the scrape read, `ConfigTables::queued_depth`, and the `busbar_member_set_queued` gauge) counts the waiters
/// of both, follows each one out, and returns to zero.
#[test]
fn queue_depth_counts_waiters_from_overlapping_egress_generations() {
    crate::test_hooks::bind_metric_words_plane();
    use crate::plane_driver::route_tables::{ConfigTables, EngineTablesView};
    crate::snapshot::init_for_test(Duration::from_secs(60));
    let gauge = crate::snapshot::MEMBER_SET_QUEUED;
    let pool = "egress-generations-overlapping-queue";
    let previous = WalkTelemetry::new([(A, "m".to_string())]);
    let current = WalkTelemetry::new([(A, "m".to_string())]);
    let tables = ConfigTables::default();

    // Each generation's far end parks its own waiter.
    let previous_waiter = previous.parked(pool);
    let current_waiter = current.parked(pool);
    assert_eq!(
        tables.queued_depth(pool),
        2,
        "the old and the new egress each still have a waiter"
    );
    assert_eq!(scraped(gauge, &[("pool", pool)]), 2.0);

    drop(previous_waiter);
    assert_eq!(
        tables.queued_depth(pool),
        1,
        "the old generation's waiter leaving keeps the new one's"
    );
    assert_eq!(scraped(gauge, &[("pool", pool)]), 1.0);

    drop(current_waiter);
    assert_eq!(
        tables.queued_depth(pool),
        0,
        "balanced completion removes every waiter"
    );
    assert_eq!(scraped(gauge, &[("pool", pool)]), 0.0);
    drop((previous, current));
    assert_eq!(
        tables.queued_depth(pool),
        0,
        "dropping drained generations changes nothing"
    );
}
