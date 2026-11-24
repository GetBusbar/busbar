// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::diagnostics::EXPORT_LOSS_TARGET;
use crate::plugin_text::PluginCode;
use busbar_contract::services::codes::{
    DISK_APPEND_FAILED, DISK_OPEN_FAILED, DISK_RENAME_FAILED, DISK_RETENTION_FAILED,
    DISK_SHIFT_FAILED,
};
use busbar_contract::services::DiskReport;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::Layer;

const INSTANCE: &str = "request-log";
const PATH: &str = "/var/log/busbar/missing/requests.log";
const NO_DIR: &str = "No such file or directory";

/// One captured event: its target, level and every field rendered as text.
#[derive(Debug, Clone)]
struct Seen {
    target: String,
    level: tracing::Level,
    fields: BTreeMap<String, String>,
}

impl Seen {
    fn text(&self) -> String {
        self.fields
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
    fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }
}

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<Seen>>>);

impl<S: tracing::Subscriber> Layer<S> for Events {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        struct Values(BTreeMap<String, String>);
        impl tracing::field::Visit for Values {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.insert(field.name().into(), value.into());
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.insert(field.name().into(), format!("{value:?}"));
            }
        }
        let mut values = Values(BTreeMap::new());
        event.record(&mut values);
        self.0.lock().unwrap().push(Seen {
            target: event.metadata().target().to_owned(),
            level: *event.metadata().level(),
            fields: values.0,
        });
    }
}

/// Run `body` under a subscriber that records every event, and return what it recorded.
fn capture(body: impl FnOnce()) -> Vec<Seen> {
    let events = Events::default();
    let subscriber = tracing_subscriber::registry().with(events.clone());
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        body();
    });
    let seen = events.0.lock().unwrap();
    seen.clone()
}

/// The export-file plugin's declared book: 7073..=7077.
fn declared(number: u16) -> Option<PluginCode> {
    (7073..=7077).contains(&number).then_some(PluginCode {
        plugin: "busbar-export-file",
        number,
    })
}

fn undeclared(_: u16) -> Option<PluginCode> {
    None
}

fn report(step: u64, rotated: bool, faults: u8, error: &'static str) -> DiskReport {
    DiskReport {
        step,
        rotated,
        faults,
        error,
    }
}

fn landed() -> DiskReport {
    report(0, false, 0, "")
}

fn with_code<'a>(seen: &'a [Seen], code: &str) -> Vec<&'a Seen> {
    seen.iter().filter(|e| e.text().contains(code)).collect()
}

#[test]
fn fault_numbers_and_words_are_the_disk_lane_convention() {
    let rows = [
        (DiskFault::Append, 7073, "append"),
        (DiskFault::Open, 7074, "open"),
        (DiskFault::Retention, 7075, "retention"),
        (DiskFault::Shift, 7076, "shift"),
        (DiskFault::Rename, 7077, "rename"),
    ];
    for (fault, number, word) in rows {
        assert_eq!(fault.number(), number, "{word}");
        assert_eq!(fault.word(), word);
    }
}

#[test]
fn latch_rearms_after_recovery() {
    let faults = DiskFaults::default();
    let seen = capture(|| {
        for r in [
            report(DISK_OPEN_FAILED, false, 0, NO_DIR),
            report(DISK_OPEN_FAILED, false, 0, NO_DIR),
            landed(),
            report(DISK_OPEN_FAILED, false, 0, NO_DIR),
        ] {
            faults.note(INSTANCE, PATH, &r, declared);
        }
    });
    assert_eq!(
        seen.len(),
        2,
        "one line per condition, re-armed by the landed append: {seen:#?}"
    );
    for event in &seen {
        let text = event.text();
        assert!(text.contains("BUSBAR-busbar-export-file-7074"), "{text}");
        assert!(text.contains(PATH), "{text}");
        assert!(text.contains(NO_DIR), "{text}");
        assert_eq!(event.field("instance"), Some(INSTANCE), "{text}");
        assert_eq!(event.field("fault"), Some("open"), "{text}");
        assert_eq!(event.level, tracing::Level::ERROR, "{text}");
        assert_eq!(event.target, EXPORT_LOSS_TARGET, "{text}");
    }
    assert_eq!(faults.count(DiskFault::Open), 3, "every attempt counts");
    assert_eq!(faults.count(DiskFault::Append), 0);
}

#[test]
fn rotation_faults_on_a_landed_append_warn_once_each_and_rearm() {
    let faults = DiskFaults::default();
    let both = DISK_SHIFT_FAILED | DISK_RENAME_FAILED;
    let seen = capture(|| {
        faults.note(INSTANCE, PATH, &report(0, false, both, ""), declared);
        faults.note(INSTANCE, PATH, &report(0, false, both, ""), declared);
    });
    assert_eq!(seen.len(), 2, "{seen:#?}");
    let shift = with_code(&seen, "BUSBAR-busbar-export-file-7076");
    let rename = with_code(&seen, "BUSBAR-busbar-export-file-7077");
    assert_eq!(shift.len(), 1, "{seen:#?}");
    assert_eq!(rename.len(), 1, "{seen:#?}");
    for event in shift.iter().chain(rename.iter()) {
        assert_eq!(event.level, tracing::Level::WARN, "no data lost: {event:?}");
        assert_eq!(event.target, EXPORT_LOSS_TARGET, "{event:?}");
        assert!(event.text().contains(PATH), "{event:?}");
    }
    assert_eq!(faults.count(DiskFault::Shift), 2);
    assert_eq!(faults.count(DiskFault::Rename), 2);
    assert_eq!(faults.count(DiskFault::Open), 0);
    assert_eq!(faults.count(DiskFault::Append), 0);

    // A rotation that succeeded clears both latches: the next failure is raised again.
    let seen = capture(|| {
        faults.note(INSTANCE, PATH, &report(0, true, 0, ""), declared);
        faults.note(INSTANCE, PATH, &report(0, false, both, ""), declared);
    });
    assert_eq!(seen.len(), 2, "re-armed by the clean rotation: {seen:#?}");
    assert_eq!(with_code(&seen, "BUSBAR-busbar-export-file-7076").len(), 1);
    assert_eq!(with_code(&seen, "BUSBAR-busbar-export-file-7077").len(), 1);
    assert_eq!(faults.count(DiskFault::Shift), 3);
    assert_eq!(faults.count(DiskFault::Rename), 3);
}

#[test]
fn an_append_without_rotation_does_not_rearm_rotation_latches() {
    let faults = DiskFaults::default();
    let seen = capture(|| {
        faults.note(
            INSTANCE,
            PATH,
            &report(0, false, DISK_RENAME_FAILED, ""),
            declared,
        );
        faults.note(INSTANCE, PATH, &landed(), declared);
        faults.note(
            INSTANCE,
            PATH,
            &report(0, false, DISK_RENAME_FAILED, ""),
            declared,
        );
    });
    assert_eq!(
        seen.len(),
        1,
        "an append that did not rotate proves nothing about rotation: {seen:#?}"
    );
    assert_eq!(faults.count(DiskFault::Rename), 2);
}

#[test]
fn retention_failure_raises_7075_once() {
    let faults = DiskFaults::default();
    let seen = capture(|| {
        faults.note(
            INSTANCE,
            PATH,
            &report(0, true, DISK_RETENTION_FAILED, ""),
            declared,
        );
        faults.note(
            INSTANCE,
            PATH,
            &report(0, true, DISK_RETENTION_FAILED, ""),
            declared,
        );
    });
    assert_eq!(seen.len(), 1, "{seen:#?}");
    let event = &seen[0];
    assert!(
        event.text().contains("BUSBAR-busbar-export-file-7075"),
        "{event:?}"
    );
    assert_eq!(event.field("fault"), Some("retention"));
    assert_eq!(event.level, tracing::Level::WARN);
    assert_eq!(event.target, EXPORT_LOSS_TARGET);
    assert_eq!(faults.count(DiskFault::Retention), 2);
}

#[test]
fn undeclared_number_still_logs_uncoded() {
    let faults = DiskFaults::default();
    let seen = capture(|| {
        faults.note(
            INSTANCE,
            PATH,
            &report(DISK_APPEND_FAILED, false, 0, "No space left on device"),
            undeclared,
        );
    });
    assert_eq!(seen.len(), 1, "fails closed: the line is always written");
    let event = &seen[0];
    let text = event.text();
    assert_eq!(event.field("fault"), Some("append"), "{text}");
    assert!(
        !text.contains("BUSBAR-"),
        "no code without a declaration: {text}"
    );
    assert!(event.field("diag").is_none(), "{text}");
    assert!(text.contains("No space left on device"), "{text}");
    assert_eq!(event.level, tracing::Level::ERROR, "{text}");
    assert_eq!(event.target, EXPORT_LOSS_TARGET, "{text}");
    assert_eq!(faults.count(DiskFault::Append), 1);
}

/// A local recorder that keeps one shared count per `fault` label of `busbar_export_disk_faults_total` and checks
/// that every registration carries exactly the bounded `{instance, fault}` labels.
#[derive(Default)]
struct FaultRecorder {
    counts: Mutex<BTreeMap<String, Arc<std::sync::atomic::AtomicU64>>>,
}

impl FaultRecorder {
    fn total(&self, fault: &str) -> u64 {
        self.counts
            .lock()
            .unwrap()
            .get(fault)
            .map_or(0, |c| c.load(std::sync::atomic::Ordering::Relaxed))
    }
}

impl metrics::Recorder for FaultRecorder {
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
        assert_eq!(key.name(), EXPORT_DISK_FAULTS_TOTAL);
        let labels: BTreeMap<&str, &str> = key.labels().map(|l| (l.key(), l.value())).collect();
        assert_eq!(
            labels.keys().copied().collect::<Vec<_>>(),
            ["fault", "instance"],
            "bounded labels only"
        );
        assert_eq!(labels["instance"], INSTANCE);
        let count = Arc::clone(
            self.counts
                .lock()
                .unwrap()
                .entry(labels["fault"].to_owned())
                .or_default(),
        );
        metrics::Counter::from_arc(count)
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

/// Design property: every occurrence is counted on `busbar_export_disk_faults_total{instance, fault}`, not only
/// the latched (logged) one, with the bounded label set.
#[test]
fn every_occurrence_counts_on_the_metric_with_bounded_labels() {
    let faults = DiskFaults::default();
    let recorder = FaultRecorder::default();
    metrics::with_local_recorder(&recorder, || {
        for r in [
            report(DISK_OPEN_FAILED, false, 0, NO_DIR),
            report(DISK_OPEN_FAILED, false, 0, NO_DIR),
            report(DISK_OPEN_FAILED, false, 0, NO_DIR),
            report(0, false, DISK_SHIFT_FAILED | DISK_RENAME_FAILED, ""),
        ] {
            faults.note(INSTANCE, PATH, &r, undeclared);
        }
    });
    assert_eq!(recorder.total("open"), 3);
    assert_eq!(recorder.total("shift"), 1);
    assert_eq!(recorder.total("rename"), 1);
    assert_eq!(recorder.total("append"), 0);
    assert_eq!(recorder.total("retention"), 0);
}
