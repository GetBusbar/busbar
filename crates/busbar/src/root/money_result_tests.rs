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
use std::sync::atomic::{AtomicU64, Ordering};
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
    let mut sites = MONEY_SITES.to_vec();
    sites.sort_unstable();
    sites.dedup();
    assert_eq!(sites.len(), 3, "one label per site: {MONEY_SITES:?}");
}

#[test]
fn a_refused_terminal_at_each_site_logs_8034_once_and_counts_one() {
    for (at, &site) in MONEY_SITES.iter().enumerate() {
        let unit = 700 + u64::try_from(at).unwrap();
        let (lines, counted) = captured(|| {
            money_result(
                site,
                UnitKey::new(unit),
                &Err(NativeAdmissionError::NotLive),
            );
        });
        assert_eq!(lines.len(), 1, "{site}: one line: {lines:?}");
        let line = &lines[0];
        assert!(
            line.contains("diag=BUSBAR-8034"),
            "{site}: coded 8034: {line}"
        );
        assert!(
            line.contains(&format!("site={site}")),
            "{site}: names the site: {line}"
        );
        assert!(
            line.contains(&format!("unit={unit}")),
            "{site}: names the unit: {line}"
        );
        assert_eq!(
            counted,
            BTreeMap::from([(
                format!("busbar_money_results_refused_total{{site={site}}}"),
                1
            )]),
            "{site}: counted once under its own site"
        );
    }
}

#[test]
fn a_terminal_that_succeeds_or_waits_logs_and_counts_nothing() {
    for site in MONEY_SITES {
        for ok in [true, false] {
            let (lines, counted) = captured(|| money_result(site, UnitKey::new(800), &Ok(ok)));
            assert!(lines.is_empty(), "{site}: Ok({ok}) logged {lines:?}");
            assert!(counted.is_empty(), "{site}: Ok({ok}) counted {counted:?}");
        }
    }
}
