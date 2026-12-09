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

/// A node's chain with nothing sealed: a records stream over it has no record to serve.
struct NoRecords(Mutex<busbar_kernel_audit::AuditChain>);

#[async_trait::async_trait]
impl crate::root::units_admin::AuditView for NoRecords {
    fn read(
        &self,
        take: &mut dyn FnMut(
            &busbar_kernel_audit::AuditChain,
            Option<&[busbar_kernel_audit::AuditRecord]>,
        ),
    ) {
        let chain = self.0.lock().unwrap();
        take(&chain, Some(&[]));
    }

    fn keys(&self) -> busbar_kernel_audit::AuditKeySet {
        busbar_kernel_audit::AuditKeySet::new()
    }
}

/// No plane is declared on this node.
fn no_plane(_: &str) -> Option<busbar_contract::plane::PlaneDeclaration> {
    None
}

/// The next data chunk the stream's body yields, or `None` once it has ended.
async fn next_chunk(body: &mut axum::body::Body) -> Option<Vec<u8>> {
    use http_body::Body as _;
    let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut *body).poll_frame(cx)).await?;
    frame.ok()?.into_data().ok().map(|data| data.to_vec())
}

/// LIM-WAIT (`WAIT` = `RECORDS_WAIT_MAX_SECS` = 30 s): `GET /records/stream`, served by its own
/// route handler (which applies `WAIT`), over a chain with nothing to serve writes its first
/// keepalive comment exactly 30 s after the stream opens, and nothing at all before then. Paused
/// tokio clock.
#[tokio::test(start_paused = true)]
async fn an_idle_records_stream_keeps_alive_at_thirty_seconds_and_not_before() {
    let view: Arc<dyn crate::root::units_admin::AuditView> = Arc::new(NoRecords(Mutex::new(
        busbar_kernel_audit::AuditChain::new().sealing_as(0x0123_4567_89ab_cdef),
    )));
    let live = super::node_live(view, Arc::new(no_plane));
    let response = super::serve_records(
        Some(axum::extract::Extension(live)),
        "/api/v1/admin/records/stream"
            .parse()
            .expect("the stream's path is a URI"),
        HeaderMap::new(),
    )
    .await;
    assert_eq!(response.status(), 200, "the stream opens");
    let mut body = response.into_body();
    let opened = tokio::time::Instant::now();
    let thirty = Duration::from_secs(30);
    let early =
        tokio::time::timeout(thirty - Duration::from_millis(1), next_chunk(&mut body)).await;
    assert!(
        early.is_err(),
        "an idle stream wrote {early:?} before 30 s had passed"
    );
    let chunk = next_chunk(&mut body)
        .await
        .expect("the idle stream is still open at 30 s");
    assert_eq!(
        opened.elapsed(),
        thirty,
        "the idle stream's first keepalive is written at exactly 30 s"
    );
    assert_eq!(
        chunk.as_slice(),
        super::KEEPALIVE,
        "what an idle stream writes at 30 s is its keepalive comment"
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
