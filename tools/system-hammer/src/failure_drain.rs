// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! One read-only control-plane observation after the first unexpected503 in a regular case.
//! Healthy traffic does not poll the gateway. Collection runs outside the request driver.

use crate::{drain::Snapshot, gateway};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type Capture = Box<dyn FnOnce() -> Result<Snapshot, &'static str> + Send>;
struct Trigger {
    start: Instant,
    capture: Mutex<Option<Capture>>,
    worker: OnceLock<Option<JoinHandle<Evidence>>>,
}

#[derive(Clone)]
pub struct Signal(Arc<Trigger>);
impl Signal {
    pub fn notify(&self) {
        self.0.worker.get_or_init(|| {
            let triggered = Instant::now();
            let capture = self.0.capture.lock().ok()?.take()?;
            let elapsed = triggered.saturating_duration_since(self.0.start);
            std::thread::Builder::new()
                .name("hammer-failure-drain".into())
                .spawn(move || {
                    let result = capture();
                    Evidence {
                        trigger_status: 503,
                        trigger_elapsed_ms: elapsed.as_millis().try_into().unwrap_or(u64::MAX),
                        capture_elapsed_ms: triggered
                            .elapsed()
                            .as_millis()
                            .try_into()
                            .unwrap_or(u64::MAX),
                        unavailable: result.as_ref().err().copied(),
                        snapshot: result.ok(),
                    }
                })
                .ok()
        });
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub trigger_status: u16,
    pub trigger_elapsed_ms: u64,
    pub capture_elapsed_ms: u64,
    /// None means the strictly typed, content-free snapshot was collected successfully.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Snapshot>,
}

fn decode(status: u16, body: &[u8]) -> Result<Snapshot, &'static str> {
    if status != 200 {
        return Err("control_plane_status");
    }
    let snapshot: Snapshot = serde_json::from_slice(body).map_err(|_| "invalid_snapshot")?;
    if snapshot.plane_writer_active > 1
        || snapshot.plane_store_active > snapshot.plane_writer_active
    {
        return Err("invalid_snapshot");
    }
    Ok(snapshot)
}

fn capture(admin: SocketAddr, bearer: &str) -> Result<Snapshot, &'static str> {
    let response = gateway::call_bounded(
        admin,
        "GET",
        "/api/v1/admin/audit/head?view=drain",
        &[("authorization".into(), format!("Bearer {bearer}"))],
        &[],
        Instant::now() + Duration::from_secs(2),
        16 * 1024,
    )
    .map_err(|_| "control_plane_unavailable")?;
    decode(response.status, &response.body)
}

pub struct Observer {
    signal: Signal,
}
impl Observer {
    pub fn start(admin: SocketAddr, bearer: String) -> Self {
        Self::start_with(move || capture(admin, &bearer))
    }
    pub(crate) fn start_with(
        capture: impl FnOnce() -> Result<Snapshot, &'static str> + Send + 'static,
    ) -> Self {
        Self {
            signal: Signal(Arc::new(Trigger {
                start: Instant::now(),
                capture: Mutex::new(Some(Box::new(capture))),
                worker: OnceLock::new(),
            })),
        }
    }
    pub fn signal(&self) -> Signal {
        self.signal.clone()
    }
    /// After all drivers finish: successful cases never created a worker or made a control-plane call.
    pub fn finish(mut self, saw_503: bool) -> Option<Evidence> {
        Arc::get_mut(&mut self.signal.0)
            .and_then(|trigger| trigger.worker.take().flatten())
            .and_then(|worker| worker.join().ok())
            .or_else(|| {
                saw_503.then_some(Evidence {
                    trigger_status: 503,
                    trigger_elapsed_ms: 0,
                    capture_elapsed_ms: 0,
                    unavailable: Some("observer_unavailable"),
                    snapshot: None,
                })
            })
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        if let Some(worker) =
            Arc::get_mut(&mut self.signal.0).and_then(|trigger| trigger.worker.take().flatten())
        {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn healthy_case_never_calls_control_plane() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let observer = Observer::start_with(move || {
            count.fetch_add(1, Ordering::SeqCst);
            Err("test")
        });
        assert!(
            observer.signal.0.worker.get().is_none(),
            "healthy case creates no thread"
        );
        assert!(observer.finish(false).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn first_failure_collects_once_and_never_returns_peer_content() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let observer = Observer::start_with(move || {
            count.fetch_add(1, Ordering::SeqCst);
            decode(503, b"authorization: Bearer secret-canary")
        });
        let signal = observer.signal();
        for _ in 0..100 {
            signal.notify();
        }
        drop(signal);
        let evidence = observer.finish(true).expect("failure evidence");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let json = serde_json::to_string(&evidence).expect("encode");
        assert!(json.contains("control_plane_status"));
        assert!(!json.contains("secret-canary"));
        assert!(evidence.snapshot.is_none());
    }

    #[test]
    fn successful_capture_serializes_only_the_typed_snapshot() {
        let mut value = serde_json::json!({"durable": true});
        for field in [
            "committed",
            "committed_requests",
            "staged",
            "intake",
            "pending",
            "pending_bytes",
            "plane",
            "dropped",
            "plane_committed",
            "batches",
            "commit_errors",
            "plane_intake",
            "plane_queued",
            "plane_in_flight",
            "plane_active_drains",
            "plane_writer_active",
            "plane_store_active",
        ] {
            value[field] = serde_json::json!(0);
        }
        value["plane_committed"] = serde_json::json!(123);
        let body = serde_json::to_vec(&value).unwrap();
        let observer = Observer::start_with(move || decode(200, &body));
        observer.signal().notify();
        let evidence = observer.finish(true).expect("capture");
        assert!(evidence.unavailable.is_none());
        assert_eq!(evidence.snapshot.expect("snapshot").plane_committed, 123);
    }

    #[test]
    fn malformed_or_content_bearing_snapshot_is_not_logged() {
        assert!(decode(200, br#"{"durable":true,"secret":"canary"}"#).is_err());
    }
}
