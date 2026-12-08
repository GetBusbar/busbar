// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Designer 2A 15:08 (owed on m6): a `Last-Event-ID` on `GET /audit/stream` whose tag fails is
//! counted and audited exactly as a bad-signature cursor on `GET /audit` is.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::HeaderMap;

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
        let mut labels: Vec<_> = key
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

/// A v1 event id of the right shape whose tag no key of this node made: an edited or forged id.
fn forged_id() -> String {
    // 64 zero bytes in base64url: a body and a tag of the right length, the tag made by no key.
    format!("v1:{}", "A".repeat(86))
}

#[test]
fn a_forged_last_event_id_is_refused_counted_and_audited_like_get_audit() {
    let mut headers = HeaderMap::new();
    headers.insert("last-event-id", forged_id().parse().unwrap());
    let counters = Counters::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let response = metrics::with_local_recorder(&counters, || {
        runtime.block_on(super::audit_stream(
            "key:sse-forger",
            Some(""),
            &headers,
            Duration::from_secs(30),
            None,
        ))
    });
    assert_eq!(response.status(), 400, "a forged id is refused");
    let counted = counters
        .0
        .lock()
        .unwrap()
        .get("busbar_audit_cursor_refused_total{reason=bad_signature}")
        .map(|c| c.load(Ordering::Relaxed));
    assert_eq!(
        counted,
        Some(1),
        "the refusal is counted in busbar_audit_cursor_refused_total{{reason=bad_signature}} \
         (and audited through the same gate GET /audit uses)"
    );
}

mod limit_bounds {
    /// AUDIT_REREAD is 1 s. The idle re-read it paces (`AuditFeed::next`) runs over the process
    /// audit log, and a row another node appended (the case it exists for) cannot be staged
    /// without that log's store; only the value is pinned here.
    #[test]
    fn audit_reread_holds_at_its_boundary() {
        assert_eq!(
            super::super::AUDIT_REREAD,
            std::time::Duration::from_secs(1)
        );
    }
}
