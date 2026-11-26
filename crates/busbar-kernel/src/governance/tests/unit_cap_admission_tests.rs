// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admission against a NAMED count cap: a group bucket's `unit_caps` entry for a sum a plane
//! declared, read by the generic admission check. The limit grammar cannot yet name a declared sum,
//! so the cap is written straight into the resolved bucket; that needs the resolved rates' private
//! group list, which is why this file is a child of `cost`'s test module (declared from
//! `src/tests/cost_tests.rs`), not of `governance`'s.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{GovState, LimitBlocked, VirtualKey};

/// The plane that declares the sum, and one that ledgers a class of the same name but declares no sum.
const OWN_PLANE: &str = "s3-unit-cap-admission-own";
const OTHER_PLANE: &str = "s3-unit-cap-admission-other";
const SUM: &str = "widget_points";
const NOW: u64 = 1_700_000_000;

fn install_fixture() {
    install_unit_sums(vec![UnitSum {
        name: SUM.into(),
        plane: OWN_PLANE.into(),
        fallback: false,
        classes: vec!["widgets".into(), "gadgets".into()].into_boxed_slice(),
    }])
    .expect("the fixture sum installs");
}

fn lane(plane: &str) -> String {
    format!("{plane}{PLANE_LANE_SEP}line-1")
}

async fn gov() -> GovState {
    GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs")
}

/// Group `g` with one minute bucket: a request cap far above anything these tests send (so the
/// bucket exists and is capped), plus a `widget_points` cap of `cap` written into its named caps.
fn rates_with_sum_cap(cap: u64) -> CostBasis {
    let limit = LimitCfg {
        of: None,
        metric: LimitMetric::Requests,
        amount: 1_000_000_000,
        per: Some(LimitWindow::Minute),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    };
    let mut groups = BTreeMap::new();
    groups.insert(
        "g".to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![limit],
            ..Default::default()
        },
    );
    let mut cm = CostBasis::resolve_parts(None, 0, &groups);
    assert_eq!(cm.groups.len(), 1, "one group");
    assert_eq!(cm.groups[0].buckets.len(), 1, "one minute bucket");
    let bucket = &mut cm.groups[0].buckets[0];
    assert!(
        bucket.unit_caps.is_empty(),
        "the grammar named no count cap"
    );
    bucket.unit_caps.push((SUM, cap));
    cm
}

fn key(id: &str) -> VirtualKey {
    VirtualKey {
        id: id.to_string(),
        generation_hash: format!("h:{id}"),
        name: id.to_string(),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: Some("g".to_string()),
        labels: BTreeMap::new(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    }
}

fn counts(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
    pairs.iter().map(|(c, n)| (c.to_string(), *n)).collect()
}

#[track_caller]
fn assert_refused_at_sum(err: LimitBlocked) {
    match err {
        LimitBlocked::Limit {
            group,
            metric,
            window,
            ..
        } => {
            assert_eq!(group, "g", "blocking group");
            assert_eq!(metric, SUM, "the refusal names the cap's own unit");
            assert_eq!(window, Some("minute"), "blocking window");
        }
        other => panic!("expected a Limit refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn named_sum_cap_refuses_at_the_cap_with_its_own_name() {
    install_fixture();
    let g = gov().await;
    let cm = rates_with_sum_cap(100);
    let k = key("vk_sum_cap");
    let own = lane(OWN_PLANE);

    g.try_admit(&cm, &k, "", NOW).expect("nothing ledgered yet");
    g.record_usage(
        &cm,
        &k,
        "",
        &own,
        &counts(&[("widgets", 60), ("gadgets", 39)]),
        NOW,
    );
    g.try_admit(&cm, &k, "", NOW)
        .expect("99 of 100: both member classes count, still under");
    g.record_usage(&cm, &k, "", &own, &counts(&[("gadgets", 1)]), NOW);
    assert_refused_at_sum(g.try_admit(&cm, &k, "", NOW).unwrap_err());

    g.try_admit(&cm, &k, "", NOW + 60)
        .expect("a fresh window counts nothing");
}

#[tokio::test]
async fn named_sum_cap_ignores_the_same_class_on_another_planes_lane() {
    install_fixture();
    let g = gov().await;
    let cm = rates_with_sum_cap(100);
    let k = key("vk_sum_cap_other_plane");

    // The same class names, ledgered on a plane that declares no such sum: not the sum's.
    g.record_usage(
        &cm,
        &k,
        "",
        &lane(OTHER_PLANE),
        &counts(&[("widgets", 1_000), ("gadgets", 1_000)]),
        NOW,
    );
    g.try_admit(&cm, &k, "", NOW)
        .expect("another plane's widgets and gadgets do not count toward the sum");

    // A class the sum does not add, on its own plane's lane, does not count either.
    g.record_usage(
        &cm,
        &k,
        "",
        &lane(OWN_PLANE),
        &counts(&[("sprockets", 1_000)]),
        NOW,
    );
    g.try_admit(&cm, &k, "", NOW)
        .expect("a class outside the sum does not count toward it");

    g.record_usage(
        &cm,
        &k,
        "",
        &lane(OWN_PLANE),
        &counts(&[("widgets", 100)]),
        NOW,
    );
    assert_refused_at_sum(g.try_admit(&cm, &k, "", NOW).unwrap_err());
}

/// The best-effort bound of a count cap under concurrency: counts land after the call, so the cap
/// refuses the NEXT admission once the ledger crosses it. Sixteen threads admit while one posts
/// usage. An admission that began after the post crossing the cap had returned (the writer's flag
/// was already set when the admission started) must be refused: the post publishes the cell under
/// the shard guard before it returns, and admission reads it under the same guard. That is zero
/// admissions past the crossing, inside the bound of at most one.
#[tokio::test]
async fn named_sum_cap_admits_nothing_after_the_ledger_crosses_under_concurrency() {
    install_fixture();
    let g = gov().await;
    let cm = rates_with_sum_cap(100);
    let k = key("vk_sum_cap_race");
    let own = lane(OWN_PLANE);
    let other = lane(OTHER_PLANE);

    const ADMITTERS: usize = 16;
    let crossed = AtomicBool::new(false);
    let admitted = AtomicU64::new(0);
    let admitted_after_crossing = AtomicU64::new(0);
    let start = std::sync::Barrier::new(ADMITTERS + 1);

    std::thread::scope(|s| {
        for _ in 0..ADMITTERS {
            s.spawn(|| {
                start.wait();
                // Keep admitting until the cap is crossed, then a tail of attempts past it.
                let mut tail = 0;
                while tail < 64 {
                    let after = crossed.load(Ordering::SeqCst);
                    if g.try_admit(&cm, &k, "", NOW).is_ok() {
                        admitted.fetch_add(1, Ordering::SeqCst);
                        if after {
                            admitted_after_crossing.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    if after {
                        tail += 1;
                    }
                    std::thread::yield_now();
                }
            });
        }
        s.spawn(|| {
            start.wait();
            // Twenty posts of 5 reach exactly the cap of 100 (refused at >= cap); each step
            // also posts the same classes on another plane's lane, which never count.
            for step in 0..20u64 {
                let class = if step.is_multiple_of(2) {
                    "widgets"
                } else {
                    "gadgets"
                };
                g.record_usage(&cm, &k, "", &own, &counts(&[(class, 5)]), NOW);
                g.record_usage(&cm, &k, "", &other, &counts(&[(class, 50)]), NOW);
                std::thread::yield_now();
            }
            crossed.store(true, Ordering::SeqCst);
        });
    });

    assert_eq!(
        admitted_after_crossing.load(Ordering::SeqCst),
        0,
        "no admission that began after the ledger crossed the cap was granted ({} granted in all)",
        admitted.load(Ordering::SeqCst)
    );
    assert_refused_at_sum(g.try_admit(&cm, &k, "", NOW).unwrap_err());
}
