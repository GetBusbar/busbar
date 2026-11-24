// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 SW-A4 (LIVE): a native ordinary terminal transfer that answers an error is no longer
//! discarded. At each of its three sites (the listener's finish, the listener's no-head end and the
//! Node's terminal stage) a refused transfer logs one BUSBAR-8034 warning naming the site and the
//! unit and counts one `busbar_money_results_refused_total{site}`; a transfer that succeeds (or has
//! no intent yet) logs and counts nothing. Which entry is installed and the answer do not change:
//! the entry keeps its custody and the pulse retries, as before.

use super::{money_result, MONEY_SITES};
use busbar_contract::UnitKey;
use busbar_kernel::plane_driver::NativeAdmissionError;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use tracing_subscriber::layer::SubscriberExt;

/// Every WARN-or-worse event, as its fields.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Lines {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if *event.metadata().level() > tracing::Level::WARN {
            return;
        }
        struct Fields(String);
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!(" {}={value:?}", field.name()));
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.push_str(&format!(" {}={value}", field.name()));
            }
        }
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
}

/// Counters only, by name and sorted labels.
#[derive(Default)]
struct Counters(Mutex<BTreeMap<String, Arc<AtomicU64>>>);

impl metrics::Recorder for Counters {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let mut labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        labels.sort();
        let name = format!("{}{{{}}}", key.name(), labels.join(","));
        metrics::Counter::from_arc(self.0.lock().unwrap().entry(name).or_default().clone())
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// Run `f` with the lines and counters captured.
fn captured(f: impl FnOnce()) -> (Vec<String>, BTreeMap<String, u64>) {
    let lines = Lines::default();
    let counters = Counters::default();
    let subscriber = tracing_subscriber::registry().with(lines.clone());
    tracing::subscriber::with_default(subscriber, || metrics::with_local_recorder(&counters, f));
    let counted = counters
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|(name, n)| (name.clone(), n.load(Ordering::Relaxed)))
        .filter(|(_, n)| *n != 0)
        .collect();
    let lines = lines.0.lock().unwrap().clone();
    (lines, counted)
}

#[test]
fn the_three_terminal_sites_are_distinct() {
    let mut names: Vec<&str> = MONEY_SITES.iter().map(|site| site.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 3, "one label per site");
    let bits = MONEY_SITES.iter().fold(0u8, |seen, site| {
        assert_eq!(site.bit.count_ones(), 1, "{}: one bit", site.name);
        assert_eq!(seen & site.bit, 0, "{}: its own bit", site.name);
        seen | site.bit
    });
    assert_eq!(bits.count_ones(), 3);
}

#[test]
fn a_refused_terminal_at_each_site_logs_8034_once_and_counts_one() {
    for (at, site) in MONEY_SITES.iter().enumerate() {
        let name = site.name;
        let unit = 700 + u64::try_from(at).unwrap();
        // The unit's own coalescing byte (its terminal slot's, in production).
        let logged = AtomicU8::new(0);
        let (lines, counted) = captured(|| {
            money_result(
                site,
                UnitKey::new(unit),
                &logged,
                &Err(NativeAdmissionError::NotLive),
            );
        });
        assert_eq!(lines.len(), 1, "{name}: one line: {lines:?}");
        let line = &lines[0];
        assert!(
            line.contains("diag=BUSBAR-8034"),
            "{name}: coded 8034: {line}"
        );
        assert!(
            line.contains(&format!("site={name}")),
            "{name}: names the site: {line}"
        );
        assert!(
            line.contains(&format!("unit={unit}")),
            "{name}: names the unit: {line}"
        );
        assert_eq!(
            counted,
            BTreeMap::from([(
                format!("busbar_money_results_refused_total{{site={name}}}"),
                1
            )]),
            "{name}: counted once under its own site"
        );
    }
}

/// Designer ruling (A4 review): the LOG coalesces per unit and site, however many retries; the
/// COUNT stays per attempt.
#[test]
fn a_unit_refused_three_times_logs_once_and_counts_three() {
    for site in &MONEY_SITES {
        let name = site.name;
        let logged = AtomicU8::new(0);
        let (lines, counted) = captured(|| {
            for _ in 0..3 {
                money_result(
                    site,
                    UnitKey::new(900),
                    &logged,
                    &Err(NativeAdmissionError::NotLive),
                );
            }
        });
        assert_eq!(
            lines.len(),
            1,
            "{name}: three refusals, one line: {lines:?}"
        );
        assert_eq!(
            counted,
            BTreeMap::from([(
                format!("busbar_money_results_refused_total{{site={name}}}"),
                3
            )]),
            "{name}: every attempt counted"
        );
    }
}

/// The coalescing is per site: the same unit refused at two sites logs once at each; another unit
/// (its own byte) logs again.
#[test]
fn the_log_coalesces_per_unit_and_site_not_across_them() {
    let [first, second, _] = &MONEY_SITES;
    let logged = AtomicU8::new(0);
    let other = AtomicU8::new(0);
    let refused = Err(NativeAdmissionError::NotLive);
    let (lines, counted) = captured(|| {
        money_result(first, UnitKey::new(901), &logged, &refused);
        money_result(second, UnitKey::new(901), &logged, &refused);
        money_result(first, UnitKey::new(901), &logged, &refused);
        money_result(first, UnitKey::new(902), &other, &refused);
    });
    assert_eq!(lines.len(), 3, "one line per (unit, site): {lines:?}");
    assert_eq!(
        counted.values().sum::<u64>(),
        4,
        "every attempt counted: {counted:?}"
    );
}

#[test]
fn a_terminal_that_succeeds_or_waits_logs_and_counts_nothing() {
    for site in &MONEY_SITES {
        let logged = AtomicU8::new(0);
        for ok in [true, false] {
            let (lines, counted) =
                captured(|| money_result(site, UnitKey::new(800), &logged, &Ok(ok)));
            assert!(lines.is_empty(), "{}: Ok({ok}) logged {lines:?}", site.name);
            assert!(
                counted.is_empty(),
                "{}: Ok({ok}) counted {counted:?}",
                site.name
            );
        }
        assert_eq!(
            logged.load(Ordering::Relaxed),
            0,
            "{}: success marked nothing",
            site.name
        );
    }
}
