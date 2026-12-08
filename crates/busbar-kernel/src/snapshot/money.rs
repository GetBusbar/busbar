// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{
    BUCKET_BUDGET_REMAINING_CENTS, BUCKET_SPEND_CENTS, BUCKET_UNITS, GOVERNED_ADMISSIONS_LIVE,
    KEY_SPEND_CENTS, KEY_UNITS_TOTAL,
};
use crate::diagnostics::{
    diag_debug, diag_warn, METRICS_KEY_GAUGE_LIMIT_EXCEEDED,
    METRICS_SCRAPE_GROUP_LEDGER_READ_FAILED, METRICS_SCRAPE_KEY_USAGE_READ_FAILED,
    METRICS_SCRAPE_LIST_KEYS_FAILED,
};
use crate::state::App;

pub(super) fn set_gauge(gauge: metrics::Gauge, value: impl Into<i128>) {
    let exact: i128 = value.into();
    gauge.set(exact as f64);
}

fn set_count_gauge(gauge: metrics::Gauge, value: busbar_contract::count::Count) {
    // Floating point belongs only at the metrics display boundary.
    gauge.set(value.micros() as f64 / 1_000_000.0);
}

/// One lane's count of every unit of the one list that lane holds a count toward, in the list's
/// order: a unit the lane holds no class of has no sample. Every name is the declaration's own.
fn lane_units(
    lane: &str,
    counts: &std::collections::BTreeMap<String, busbar_contract::count::Count>,
) -> Vec<(&'static str, busbar_contract::count::Count)> {
    use crate::governance::units;
    let mut held = Vec::new();
    units::each_unit_name(|unit| {
        if !counts
            .keys()
            .any(|class| units::counts_toward(unit, lane, class))
        {
            return;
        }
        let pairs = counts.iter().map(|(class, n)| (class.as_str(), *n));
        if let Ok(total) = units::total_of(unit, lane, pairs) {
            held.push((unit, total));
        }
    });
    held
}

/// Every lane's [`lane_units`] added up per unit, in the list's order.
fn units_over(
    lanes: &[(
        String,
        std::collections::BTreeMap<String, busbar_contract::count::Count>,
    )],
) -> Vec<(&'static str, busbar_contract::count::Count)> {
    let mut totals: Vec<(&'static str, busbar_contract::count::Count)> = Vec::new();
    for (lane, counts) in lanes {
        for (unit, n) in lane_units(lane, counts) {
            match totals.iter_mut().find(|(have, _)| *have == unit) {
                Some((_, total)) => *total = total.checked_add(n).unwrap_or(*total),
                None => totals.push((unit, n)),
            }
        }
    }
    // The list's order, whatever lane named a unit first.
    let mut ordered = Vec::with_capacity(totals.len());
    crate::governance::units::each_unit_name(|unit| {
        if let Some(&found) = totals.iter().find(|(have, _)| *have == unit) {
            ordered.push(found);
        }
    });
    ordered
}

fn metric_labels(
    key: &busbar_contract::records::VirtualKey,
) -> impl Iterator<Item = (&String, &String)> {
    key.labels.iter()
}

pub(super) async fn refresh_money_gauges(app: &App, now: u64) -> Result<(), &'static str> {
    if let Some(gov) = &app.governance {
        refresh_governance_gauges(gov, &app.cost, now).await?;
    }
    Ok(())
}

/// Each bucket's scrape view, in `ids`' order: one batched read; when that fails, each bucket read
/// alone, and a bucket whose own read fails is `None` (told to `skipped`), so one bad bucket skips
/// only its own gauges (BUSBAR-5036, BUSBAR-5037).
async fn scrape_each(
    gov: &crate::governance::GovState,
    cost: &crate::cost::CostBasis,
    ids: &[(&str, &str)],
    now: u64,
    skipped: impl Fn(&str, &busbar_contract::records::RecordStoreError),
) -> Vec<Option<crate::governance::KeyScrape>> {
    if let Ok(views) = gov.scrape_usage_async(cost, ids, now).await {
        return views.into_iter().map(Some).collect();
    }
    let mut each = Vec::with_capacity(ids.len());
    for id in ids {
        match gov
            .scrape_usage_async(cost, std::slice::from_ref(id), now)
            .await
        {
            Ok(mut view) => each.push(view.pop()),
            Err(e) => {
                skipped(id.0, &e);
                each.push(None);
            }
        }
    }
    each
}

/// The money gauges of one scrape. A store failure skips only what it hides: a key listing that
/// fails skips the per-key gauges (BUSBAR-5034), one key's or one group bucket's failed usage read
/// skips that key or bucket; every other gauge still refreshes and the scrape is served.
pub(super) async fn refresh_governance_gauges(
    gov: &crate::governance::GovState,
    cost: &crate::cost::CostBasis,
    now: u64,
) -> Result<(), &'static str> {
    // The member label is the word the fallback plane states (D287), read once per scrape; no word,
    // no such label.
    let member_label = crate::telemetry::MetricWords::of_fallback().member;
    // The admission gate first: in memory, so a store outage below never hides it.
    let gate = gov.admissions();
    set_gauge(metrics::gauge!(GOVERNED_ADMISSIONS_LIVE), gate.live());
    match gov.all_keys_async().await {
        Ok(keys) => refresh_key_gauges(gov, cost, &keys, member_label, now).await,
        Err(e) => {
            diag_debug!(METRICS_SCRAPE_LIST_KEYS_FAILED, error = %e, "metrics scrape: failed to list virtual keys; skipping per-key spend/token gauges");
        }
    }

    let buckets: Vec<_> = cost
        .groups()
        .iter()
        .flat_map(|group| group.buckets.iter().map(move |bucket| (group, bucket)))
        .collect();
    let ids: Vec<(&str, &str)> = buckets
        .iter()
        .map(|(_, bucket)| (bucket.bucket_id.as_str(), bucket.window))
        .collect();
    let views = scrape_each(gov, cost, &ids, now, |bucket, e| {
        diag_debug!(METRICS_SCRAPE_GROUP_LEDGER_READ_FAILED, bucket, error = %e, "metrics scrape: group ledger read failed; skipping bucket");
    })
    .await;
    for ((group, bucket), view) in buckets.into_iter().zip(views) {
        let Some(view) = view else { continue };
        let dims = |extra: &[(Option<&'static str>, String)]| -> Vec<metrics::Label> {
            let mut labels = vec![
                metrics::Label::new("bucket", bucket.bucket_id.clone()),
                metrics::Label::new("group", group.name.clone()),
                metrics::Label::new("window", bucket.window),
            ];
            for (k, v) in extra {
                if let Some(k) = k {
                    labels.push(metrics::Label::new(*k, v.clone()));
                }
            }
            labels
        };
        let derived = view.usage;
        set_gauge(
            metrics::gauge!(BUCKET_SPEND_CENTS, dims(&[])),
            derived.spend_cents,
        );

        if let Some(cap) = bucket.budget_cap {
            let remaining = cap.saturating_sub(derived.spend_cents).max(0);
            set_gauge(
                metrics::gauge!(BUCKET_BUDGET_REMAINING_CENTS, dims(&[])),
                remaining,
            );
        }
        for (member, counts) in &view.lanes {
            for (unit, v) in lane_units(member, counts) {
                set_count_gauge(
                    metrics::gauge!(
                        BUCKET_UNITS,
                        dims(&[(member_label, member.clone()), (Some("unit"), unit.into())])
                    ),
                    v,
                );
            }
        }
    }
    Ok(())
}

/// The per-key spend and unit gauges of the listed `keys`; a key whose usage read fails is skipped
/// for this scrape (BUSBAR-5036) and the rest still refresh.
async fn refresh_key_gauges(
    gov: &crate::governance::GovState,
    cost: &crate::cost::CostBasis,
    keys: &[busbar_contract::records::VirtualKey],
    member_label: Option<&'static str>,
    now: u64,
) {
    let key_gauge_limit = crate::limits::key_gauge_limit();

    static KEY_GAUGE_LIMIT_WARNED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    if keys.len() > key_gauge_limit {
        if !KEY_GAUGE_LIMIT_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            diag_warn!(
                METRICS_KEY_GAUGE_LIMIT_EXCEEDED,
                key_count = keys.len(),
                limit = key_gauge_limit,
                "metrics scrape: virtual-key count exceeds per-key gauge limit; emitting gauges \
                 for only the first `limit` keys to bound cardinality and scrape-path DB load",
            );
        } else {
            diag_debug!(
                METRICS_KEY_GAUGE_LIMIT_EXCEEDED,
                key_count = keys.len(),
                limit = key_gauge_limit,
                "metrics scrape: virtual-key count still exceeds per-key gauge limit; emitting \
                 gauges for only the first `limit` keys to bound cardinality and scrape-path DB \
                 load",
            );
        }
    } else {
        KEY_GAUGE_LIMIT_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    let keys = &keys[..keys.len().min(key_gauge_limit)];
    let ids: Vec<(&str, &str)> = keys
        .iter()
        .map(|key| (key.id.as_str(), crate::governance::WINDOW_TOTAL))
        .collect();
    let views = scrape_each(gov, cost, &ids, now, |key, e| {
        diag_debug!(METRICS_SCRAPE_KEY_USAGE_READ_FAILED, key, error = %e, "metrics scrape: usage read failed; skipping key");
    })
    .await;
    for (key, view) in keys.iter().zip(views) {
        let Some(view) = view else { continue };
        let labels: Vec<metrics::Label> = metric_labels(key)
            .map(|(k, v)| metrics::Label::new(k.clone(), v.clone()))
            .collect();
        let mut base = Vec::with_capacity(labels.len() + 1);
        base.push(metrics::Label::new("key", key.id.clone()));
        base.extend(labels.iter().cloned());
        set_gauge(
            metrics::gauge!(KEY_SPEND_CENTS, base.clone()),
            view.usage.spend_cents,
        );
        for (unit, n) in units_over(&view.lanes) {
            let mut series = Vec::with_capacity(base.len() + 1);
            series.push(base[0].clone());
            series.push(metrics::Label::new("unit", unit));
            series.extend(base[1..].iter().cloned());
            set_count_gauge(metrics::gauge!(KEY_UNITS_TOTAL, series), n);
        }

        for (member, counts) in &view.lanes {
            for (unit, v) in lane_units(member, counts) {
                let mut series = Vec::with_capacity(labels.len() + 3);
                series.push(metrics::Label::new("bucket", key.id.clone()));
                series.extend(labels.iter().cloned());
                if let Some(word) = member_label {
                    series.push(metrics::Label::new(word, member.clone()));
                }
                series.push(metrics::Label::new("unit", unit));
                set_count_gauge(metrics::gauge!(BUCKET_UNITS, series), v);
            }
        }
    }
}
