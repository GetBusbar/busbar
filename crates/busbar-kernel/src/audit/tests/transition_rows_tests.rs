// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 N8: every breaker transition of a plugin instance (opened, probing, closed, stopped,
//! reopened) is one `plugin.health` row of its own, never folded into another row of the same second (engine
//! events coalesce per (action, instance) per second; a transition must not), and moves the instance's state
//! gauge `busbar_plugin_breaker_state{kind,instance}`.

use std::sync::{Arc, Mutex};

use super::*;
use crate::breaker_readout::PluginBreakerReading;

const TRANSITIONS: [(&str, &str, &str); 5] = [
    ("open", "fault", "error"),
    ("probing", "cooldown", "warning"),
    ("closed", "probe", "info"),
    ("stopped", "integrity", "error"),
    ("reopened", "operator", "info"),
];

type GaugeSet = (String, Vec<(String, String)>, f64);

/// The gauge sets a scrape made: (name, labels, value).
#[derive(Default)]
struct Gauges(Mutex<Vec<GaugeSet>>);

struct OneGauge {
    key: metrics::Key,
    seen: Arc<Gauges>,
}

impl metrics::GaugeFn for OneGauge {
    fn increment(&self, _: f64) {}
    fn decrement(&self, _: f64) {}
    fn set(&self, value: f64) {
        let labels = self
            .key
            .labels()
            .map(|label| (label.key().to_owned(), label.value().to_owned()))
            .collect();
        self.seen.0.lock().unwrap_or_else(|p| p.into_inner()).push((
            self.key.name().to_owned(),
            labels,
            value,
        ));
    }
}

#[derive(Default)]
struct Recorder(Arc<Gauges>);

impl metrics::Recorder for Recorder {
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
    fn register_counter(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        metrics::Counter::noop()
    }
    fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::from_arc(Arc::new(OneGauge {
            key: key.clone(),
            seen: Arc::clone(&self.0),
        }))
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

#[tokio::test]
async fn every_transition_writes_one_audit_row_and_moves_the_gauge() {
    let _guard = crate::persistence::undrained::ledger_test_guard().await;
    const RESOURCE: &str = "hook:n8-transitions";
    // All five within one second: an engine event of the same (action, instance) would fold into the first.
    for (state, cause, _) in TRANSITIONS {
        engine_transition(plugin_health("hook", "n8-transitions", state, cause));
    }
    crate::audit::auditlog::drain_queued_audit();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let rows = loop {
        let rows = crate::audit::auditlog::AUDIT_LOG.list_filtered(
            0,
            16,
            Some("plugin.health"),
            Some(RESOURCE),
        );
        if rows.len() >= TRANSITIONS.len() || tokio::time::Instant::now() >= deadline {
            break rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };
    assert_eq!(
        rows.len(),
        TRANSITIONS.len(),
        "one row per transition, none coalesced"
    );
    // Newest first.
    for ((state, cause, severity), row) in TRANSITIONS.iter().zip(rows.iter().rev()) {
        assert_eq!(
            row.data.as_str(),
            format!("{{\"cause\":\"{cause}\",\"state\":\"{state}\"}}"),
            "{state}"
        );
        assert_eq!(row.severity, *severity, "{state}");
        assert!(
            !row.data.as_str().contains("coalesced"),
            "{state}: nothing folded into it"
        );
    }

    // The gauge: each transition's state, as the instance's breaker reads it at a scrape.
    let recorder = Recorder::default();
    for (state, value) in [
        ("open", 2.0),
        ("probing", 1.0),
        ("closed", 0.0),
        ("stopped", 3.0),
    ] {
        let reading = PluginBreakerReading {
            kind: "hook",
            instance: "n8-transitions".into(),
            state: value as u8,
            trips: 1,
            since: 0,
            cooldown_until: 0,
            ok: 0,
            err: 0,
            last_reason: "",
        };
        metrics::with_local_recorder(&recorder, || {
            crate::snapshot::emit_plugin_breakers(std::slice::from_ref(&reading));
        });
        let seen = recorder.0 .0.lock().unwrap_or_else(|p| p.into_inner());
        let last = seen.last().expect("a gauge was set");
        assert_eq!(last.0, crate::snapshot::PLUGIN_BREAKER_STATE, "{state}");
        assert_eq!(
            last.1,
            vec![
                ("kind".to_owned(), "hook".to_owned()),
                ("instance".to_owned(), "n8-transitions".to_owned())
            ],
            "{state}"
        );
        assert_eq!(last.2, value, "{state}: the gauge moved");
    }
}

/// Designer 2A point 8: the transition rows a refusing audit queue holds are bounded. Past
/// `TRANSITIONS_HELD_MAX` a refused transition is not kept on its own: it folds into its key's one held summary
/// row, which counts it (`data.coalesced`), so a long refusal neither grows memory without bound nor loses the
/// count.
#[test]
fn held_transitions_are_capped_and_the_rest_fold_into_one_counted_summary() {
    let mut coalescer = super::Coalescer::default();
    let over = 5;
    for n in 0..super::TRANSITIONS_HELD_MAX + over {
        let state = if n.is_multiple_of(2) {
            "open"
        } else {
            "closed"
        };
        coalescer.hold_distinct(super::plugin_health("hook", "capped", state, "fault"));
    }
    assert_eq!(
        coalescer.transitions.len(),
        super::TRANSITIONS_HELD_MAX,
        "the held transitions stop at the cap"
    );
    let held = coalescer.take_held();
    assert_eq!(held.len(), 1, "one summary row for the rest");
    assert_eq!(
        held[0].1,
        (over - 1) as u64,
        "the summary row counts every transition past the cap (itself plus the folded)"
    );
}
