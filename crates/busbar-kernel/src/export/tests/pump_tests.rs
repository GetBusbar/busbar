// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! W2-SW-EXPORT red-first: the kernel's export lane delivers STREAM_METRICS, STREAM_LOGS and STREAM_TRACES
//! (0/1/2) through a kind-level `ExportPort` double (rule 17 Δ4: no real export image) in the round-33 shape:
//! pump-minted `delivery`, counted `attempt`, the ACK-prefix split, APPEND to the bound destination and custody
//! counted per (stream, level). The real-image arms (the file-sink and wire-protocol exporters) are filed on #217.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::export_calls::{Delivered as Queued, Family, Sample};
use busbar_plugin_sdk::host_side::caller::{BoxFut, InstanceLimits};
use busbar_plugin_sdk::kinds::export::export as x;

use super::{BoundDisk, PortDoor};
use crate::off_path::export_pump;
use busbar_contract::secure::SecureVec;
use busbar_ports::binder::{BindError, ConfigBinder, DestDef, RefSource, TrustAnchor};
use busbar_ports::export::{Custody, Delivered, ExportPort, FamilyIn, RecorderNeeds, ScopeInfo};
use busbar_ports::{CallCx, PortError};

/// One family as the fake port rendered it: kind, name, unit, and each sample (kind, value, stamp, labels).
type Rendered = (
    u32,
    String,
    u32,
    Vec<(u32, f64, f64, Vec<(String, String)>)>,
);

const WAIT: Duration = Duration::from_secs(5);
const ACCEPTED: Custody = Custody {
    level: x::CUSTODY_ACCEPTED,
    recheck_s: 0,
};

#[test]
fn retry_wait_keeps_the_host_floor_and_shared_backoff_ceiling() {
    for hint in [None, Some(0)] {
        let wait = super::Shared::resend_wait(2, hint);
        assert!(wait >= Duration::from_millis(100));
        assert!(wait <= Duration::from_millis(250));
    }
    assert!(super::Shared::resend_wait(u32::MAX, None) <= Duration::from_secs(60));
    assert_eq!(
        super::Shared::resend_wait(2, Some(2)),
        Duration::from_secs(2)
    );
    assert_eq!(
        super::Shared::resend_wait(2, Some(301)),
        Duration::from_secs(300)
    );
}

#[derive(Debug, Clone, PartialEq)]
struct Call {
    stream: u32,
    delivery: u64,
    attempt: u32,
    lines: Vec<Vec<u8>>,
}

/// The kind-level export double: answers from a script (default: ACK every line, ACCEPTED) and reports each
/// `deliver` call on a channel.
struct Double {
    streams: u32,
    span: bool,
    ceiling: Option<u32>,
    scopes: Vec<ScopeInfo>,
    script: Mutex<VecDeque<Result<Delivered, PortError>>>,
    calls: Mutex<Sender<Call>>,
    /// When set, the next `deliver` holds the pump until the test sends on it.
    gate: Mutex<Option<Receiver<()>>>,
    pending: bool,
    rendered: Mutex<Vec<Rendered>>,
    /// Each call's `(deadline, mono_ns)` as the pump set it.
    cxs: Mutex<Vec<(Instant, u64)>>,
}

impl Double {
    fn new(streams: &[u32]) -> (Arc<Self>, Receiver<Call>) {
        let (tx, rx) = channel();
        let d = Arc::new(Self {
            streams: streams.iter().fold(0, |m, s| m | (1 << s)),
            span: false,
            ceiling: None,
            scopes: vec![ScopeInfo {
                scope: x::SCOPE_METRICS,
                path: "/metrics".into(),
            }],
            script: Mutex::new(VecDeque::new()),
            calls: Mutex::new(tx),
            gate: Mutex::new(None),
            pending: false,
            rendered: Mutex::new(Vec::new()),
            cxs: Mutex::new(Vec::new()),
        });
        (d, rx)
    }

    fn answer(&self, a: Result<Delivered, PortError>) {
        self.script.lock().unwrap().push_back(a);
    }
}

impl ExportPort for Double {
    fn streams(&self) -> u32 {
        self.streams
    }
    fn scopes(&self) -> &[ScopeInfo] {
        &self.scopes
    }
    fn recorder(&self) -> Option<RecorderNeeds> {
        Some(RecorderNeeds {
            retention_s: 60,
            key_gauge_limit: 7,
        })
    }
    fn span_records(&self) -> bool {
        self.span
    }
    fn deliver<'a>(
        &'a self,
        cx: CallCx,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: &'a [&'a [u8]],
    ) -> BoxFut<'a, Result<Delivered, PortError>> {
        self.cxs.lock().unwrap().push((cx.deadline, cx.mono_ns));
        let answer = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(Delivered::Acked {
                accepted: lines.len() as u64,
                custody: ACCEPTED,
            }));
        let _ = self.calls.lock().unwrap().send(Call {
            stream,
            delivery,
            attempt,
            lines: lines.iter().map(|l| l.to_vec()).collect(),
        });
        let gate = self.gate.lock().unwrap().take();
        if let Some(g) = gate {
            let _ = g.recv_timeout(WAIT);
        }
        if self.pending {
            Box::pin(futures::future::pending())
        } else {
            Box::pin(async move { answer })
        }
    }
    fn custody_ceiling(&self) -> Option<u32> {
        self.ceiling
    }
    fn pending_capacity(&self) -> Option<u64> {
        None
    }
    /// The export-file plugin's declared book: the disk lane's fault numbers 7073..=7077.
    fn declared_code(&self, number: u16) -> Option<busbar_ports::PluginCode> {
        (7073..=7077)
            .contains(&number)
            .then_some(busbar_ports::PluginCode {
                plugin: "busbar-export-file",
                number,
            })
    }
    fn confirm(&self, _cx: CallCx, _delivery: u64) -> BoxFut<'_, Result<Custody, PortError>> {
        Box::pin(async {
            Err(PortError::Refused {
                code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
                text: "the double does not declare confirm".into(),
                error: None,
            })
        })
    }
    fn render(
        &self,
        scope: u32,
        snapshot: &[FamilyIn<'_>],
        sink: &mut dyn FnMut(&str, &[u8]),
    ) -> Result<(), PortError> {
        let mut seen = self.rendered.lock().unwrap();
        for f in snapshot {
            seen.push((
                scope,
                f.name.to_string(),
                f.kind,
                f.samples
                    .iter()
                    .map(|s| {
                        (
                            s.role,
                            s.value,
                            s.bound,
                            s.labels
                                .iter()
                                .map(|(k, v)| (k.to_string(), v.to_string()))
                                .collect(),
                        )
                    })
                    .collect(),
            ));
        }
        sink("text/plain; version=0.0.4", b"rendered");
        Ok(())
    }
}

/// The pump's instance in these tests: the one its [`BoundDisk`] asks the binder about.
const INSTANCE: u64 = 1;

/// A real bound disk: the host's disk lane over a binder that binds exactly one `dest` handle of [`INSTANCE`]
/// to a fresh file ([`Disk::at`]), or none at all ([`Disk::foreign`]). What landed is read back from the file.
struct Disk {
    bound: Arc<BoundDisk>,
    path: Option<Arc<str>>,
}

impl Disk {
    fn at(handle: u32) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let file = std::env::temp_dir().join(format!(
            "busbar-export-pump-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let path: Arc<str> = Arc::from(file.to_str().expect("a UTF-8 temp dir"));
        let dest = Arc::new(DestDef {
            key: Arc::from(handle.to_string()),
            path: Arc::clone(&path),
            rotate_mb: 64,
            keep: 0,
        });
        Self::over(Dests(Some((handle, dest))), Some(path))
    }

    fn foreign() -> Self {
        Self::over(Dests(None), None)
    }

    /// `handle` bound to the chosen `path`, rotated at `rotate_mb` MiB and keeping `keep` archives.
    fn bound_to(handle: u32, path: &std::path::Path, rotate_mb: u64, keep: u32) -> Self {
        let path: Arc<str> = Arc::from(path.to_str().expect("a UTF-8 temp dir"));
        let dest = Arc::new(DestDef {
            key: Arc::from(handle.to_string()),
            path: Arc::clone(&path),
            rotate_mb,
            keep,
        });
        Self::over(Dests(Some((handle, dest))), Some(path))
    }

    fn over(dests: Dests, path: Option<Arc<str>>) -> Self {
        let lane = Arc::new(crate::host_disk::DiskLane::default());
        Self {
            bound: Arc::new(BoundDisk::new(INSTANCE, Arc::new(dests), lane)),
            path,
        }
    }

    fn bound(&self) -> Arc<BoundDisk> {
        Arc::clone(&self.bound)
    }

    /// The bytes on the bound file so far (none before the first append).
    fn appended(&self) -> Vec<u8> {
        let path = self.path.as_deref().expect("a bound disk");
        match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => panic!("{path}: {e}"),
        }
    }
}

/// The binder side of [`Disk`]: the one bound `dest` (handle, definition) of [`INSTANCE`], or none. The pump
/// only looks destinations up; its file goes with the last [`BoundDisk`] holding it.
struct Dests(Option<(u32, Arc<DestDef>)>);

impl Drop for Dests {
    fn drop(&mut self) {
        if let Some((_, dest)) = &self.0 {
            let _ = std::fs::remove_file(&*dest.path);
        }
    }
}

impl ConfigBinder for Dests {
    fn bind(
        &self,
        _: u64,
        _: &[u8],
        _: &[&str],
        _: &[&str],
        _: &[&str],
        _: &[&str],
    ) -> Result<SecureVec, BindError> {
        unreachable!("the export pump binds no config")
    }
    fn resolve_refs<'a>(
        &'a self,
        _: u64,
        _: u32,
        _: SecureVec,
        _: &'a dyn RefSource,
    ) -> BoxFut<'a, Result<SecureVec, BindError>> {
        unreachable!("the export pump resolves no reference")
    }
    fn unbind(&self, _: u64) {}
    fn bind_any(
        &self,
        _: u64,
        _: &[u8],
        _: &[&str],
        _: &[&str],
        _: &[&str],
        _: &[&str],
    ) -> Result<SecureVec, BindError> {
        unreachable!("the export pump binds no config")
    }
    fn unbind_refs(&self, _: u64, _: &[u8]) -> Result<SecureVec, BindError> {
        unreachable!("the export pump restores no config")
    }
    fn secret(&self, _: u64, _: u32) -> Option<busbar_contract::secret_ref::SecretRef> {
        None
    }
    fn trust(&self, _: u64, _: u32) -> Option<Arc<TrustAnchor>> {
        None
    }
    fn dest(&self, instance: u64, handle: u32) -> Option<Arc<DestDef>> {
        match &self.0 {
            Some((bound, dest)) if instance == INSTANCE && handle == *bound => {
                Some(Arc::clone(dest))
            }
            _ => None,
        }
    }
}

fn open(port: Arc<Double>, disk: Arc<BoundDisk>) -> Arc<PortDoor> {
    PortDoor::open(
        "export.test",
        port,
        disk,
        &InstanceLimits::default(),
        Arc::new(Observations::default()),
        clock(),
    )
    .expect("the pump starts")
}

/// The system host clock, as the root builds it.
fn clock() -> busbar_contract::clock::HostClock {
    fn sleep(at: Instant) -> busbar_contract::clock::Sleep {
        Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(at)))
    }
    busbar_contract::clock::HostClock::system(sleep)
}

fn send(door: &PortDoor, stream: u32, line: &str) {
    assert_eq!(
        door.deliver(stream as u8, line.as_bytes().to_vec(), Box::new(())),
        Queued::Queued
    );
}

fn next(rx: &Receiver<Call>) -> Call {
    rx.recv_timeout(WAIT).expect("the pump called deliver")
}

#[test]
fn prepared_export_does_not_start_delivery_until_publication() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    let door = PortDoor::prepare(
        "prepared",
        port,
        Disk::at(0).bound(),
        &InstanceLimits::default(),
        Arc::new(Observations::default()),
        clock(),
    );
    assert!(door.pump.lock().unwrap().is_none());
    send(&door, x::STREAM_LOGS, "held");
    assert!(matches!(
        rx.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));
    door.start().expect("publication starts the prepared pump");
    assert!(door.start().is_err(), "one candidate can start only once");
    assert_eq!(next(&rx).lines, vec![b"held".to_vec()]);
    assert!(door.stop_until(Instant::now() + WAIT).clean());
    assert!(
        door.start().is_err(),
        "a stopped generation cannot be restarted"
    );
}

#[test]
fn streams_0_1_2_reach_the_port_with_minted_deliveries() {
    let (port, rx) = Double::new(&[x::STREAM_METRICS, x::STREAM_LOGS, x::STREAM_TRACES]);
    let door = open(port, Disk::at(0).bound());
    assert_eq!(door.streams(), &[0, 1, 2]);
    let mut seen = Vec::new();
    for stream in [x::STREAM_METRICS, x::STREAM_LOGS, x::STREAM_TRACES] {
        send(&door, stream, &format!("{{\"s\":{stream}}}"));
        let call = next(&rx);
        assert_eq!(call.stream, stream);
        assert_eq!(call.attempt, 1, "a first send is attempt 1");
        assert_ne!(call.delivery, 0, "a delivery id is never 0");
        assert_eq!(call.lines, vec![format!("{{\"s\":{stream}}}").into_bytes()]);
        seen.push(call.delivery);
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 3, "each line set gets its own delivery id");
    assert_eq!(door.custody_total(x::STREAM_LOGS, x::CUSTODY_ACCEPTED), 1);
}

#[test]
fn an_undeclared_stream_is_shed_not_delivered() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    let door = open(port, Disk::at(0).bound());
    assert_eq!(
        door.deliver(x::STREAM_TRACES as u8, b"{}".to_vec(), Box::new(())),
        Queued::Shed
    );
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
}

#[test]
fn a_failed_send_resends_the_same_delivery_with_the_next_attempt() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Err(PortError::Failed {
        code: 1,
        text: "down".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }));
    let door = open(port, Disk::at(0).bound());
    send(&door, x::STREAM_LOGS, "a");
    let first = next(&rx);
    let again = next(&rx);
    assert_eq!(
        again.delivery, first.delivery,
        "a resend keeps its delivery"
    );
    assert_eq!(again.attempt, first.attempt + 1);
    assert_eq!(again.lines, first.lines);
}

#[test]
fn the_unaccepted_rest_is_a_new_line_set_with_the_next_attempt() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    let (release, gate) = channel();
    *port.gate.lock().unwrap() = Some(gate);
    // "x" is acked whole; the set {a, b} is acked 1 of 2.
    port.answer(Ok(Delivered::Acked {
        accepted: 1,
        custody: ACCEPTED,
    }));
    port.answer(Ok(Delivered::Acked {
        accepted: 1,
        custody: ACCEPTED,
    }));
    let door = open(port, Disk::at(0).bound());
    send(&door, x::STREAM_LOGS, "x");
    let _ = next(&rx); // the pump is held inside this call
    send(&door, x::STREAM_LOGS, "a");
    send(&door, x::STREAM_LOGS, "b");
    release.send(()).unwrap();
    let set = next(&rx);
    assert_eq!(set.lines, vec![b"a".to_vec(), b"b".to_vec()]);
    assert_eq!(set.attempt, 1);
    let rest = next(&rx);
    assert_eq!(rest.lines, vec![b"b".to_vec()]);
    assert_ne!(rest.delivery, set.delivery, "the rest is a new line set");
    assert_eq!(rest.attempt, set.attempt + 1);
}

#[test]
fn an_append_with_no_bytes_lands_the_delivered_lines_verbatim() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Ok(Delivered::Append {
        dest: 0,
        bytes: None,
        accepted: 1,
    }));
    let disk = Disk::at(0);
    let door = open(port, disk.bound());
    send(&door, x::STREAM_LOGS, "{\"a\":1}");
    let _ = next(&rx);
    let deadline = std::time::Instant::now() + WAIT;
    while door.custody_total(x::STREAM_LOGS, x::CUSTODY_ACCEPTED) == 0
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(disk.appended(), b"{\"a\":1}\n");
    assert_eq!(
        door.custody_total(x::STREAM_LOGS, x::CUSTODY_ACCEPTED),
        1,
        "an APPEND counts ACCEPTED, never DURABLE"
    );
    assert_eq!(door.custody_total(x::STREAM_LOGS, x::CUSTODY_DURABLE), 0);
}

#[test]
fn a_foreign_destination_drops_the_lines_without_a_resend() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Ok(Delivered::Append {
        dest: 9,
        bytes: None,
        accepted: 1,
    }));
    let door = open(port, Disk::foreign().bound());
    send(&door, x::STREAM_LOGS, "a");
    let _ = next(&rx);
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    assert_eq!(door.dropped(), 1);
}

#[test]
fn facts_and_ceiling_are_read_through_the_port() {
    let (tx, _rx) = channel();
    let port = Arc::new(Double {
        streams: 1 << x::STREAM_TRACES,
        span: true,
        ceiling: Some(x::CUSTODY_DURABLE),
        scopes: Vec::new(),
        script: Mutex::new(VecDeque::new()),
        calls: Mutex::new(tx),
        gate: Mutex::new(None),
        pending: false,
        rendered: Mutex::new(Vec::new()),
        cxs: Mutex::new(Vec::new()),
    });
    let door = open(port, Disk::at(0).bound());
    assert!(door.takes_span_records());
    assert_eq!(door.custody_ceiling(), Some(x::CUSTODY_DURABLE));
    let r = door.recorder_requirements().expect("D_RECORDER read");
    assert_eq!((r.retention_seconds, r.key_gauge_limit), (60, 7));
    assert!(door.routes().is_empty());
}

#[test]
fn a_scrape_renders_the_lowered_snapshot_at_scope_metrics() {
    let (port, _rx) = Double::new(&[x::STREAM_METRICS]);
    let door = open(port.clone(), Disk::at(0).bound());
    let sample = |name: &str, labels: &[(&str, &str)], value: &str| Sample {
        name: name.into(),
        labels: labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        value: value.into(),
    };
    let fam = Family {
        name: "lat".into(),
        help: Some("latency".into()),
        unit: None,
        kind: busbar_contract::export_calls::kind_of("histogram").unwrap(),
        samples: vec![
            sample("lat_bucket", &[("route", "r"), ("le", "0.5")], "3"),
            sample("lat_sum", &[("route", "r")], "1.25"),
            sample("lat_count", &[("route", "r")], "3"),
        ],
    };
    assert_eq!(door.scrape(&[fam]).unwrap(), b"rendered");
    let seen = port.rendered.lock().unwrap();
    let (scope, name, kind, samples) = &seen[0];
    assert_eq!(
        (*scope, name.as_str(), *kind),
        (x::SCOPE_METRICS, "lat", x::FAMILY_HISTOGRAM)
    );
    assert_eq!(samples[0].0, x::SAMPLE_BUCKET);
    assert_eq!(samples[0].2, 0.5, "le becomes the bound");
    assert_eq!(samples[0].3, vec![("route".to_string(), "r".to_string())]);
    assert_eq!(samples[1].0, x::SAMPLE_SUM);
    assert!(samples[1].2.is_nan());
    assert_eq!(samples[2].0, x::SAMPLE_COUNT);
    assert_eq!(samples[2].1, 3.0);
}

/// One family exactly as a port is lent it: kind, name, help, and each sample's role, value bits, bound bits,
/// stamp and labels. Floats as bits, so NaN compares and -0.0 differs from 0.0.
type Lent = (
    u32,
    String,
    String,
    Vec<(u32, u64, u64, u64, Vec<(String, String)>)>,
);

fn lent(snapshot: &[FamilyIn<'_>]) -> Vec<Lent> {
    snapshot
        .iter()
        .map(|f| {
            (
                f.kind,
                f.name.to_string(),
                f.help.to_string(),
                f.samples
                    .iter()
                    .map(|s| {
                        (
                            s.role,
                            s.value.to_bits(),
                            s.bound.to_bits(),
                            s.ts_ms,
                            s.labels
                                .iter()
                                .map(|(k, v)| (k.to_string(), v.to_string()))
                                .collect(),
                        )
                    })
                    .collect(),
            )
        })
        .collect()
}

/// The lowering as it was before the flat lists (a list per family of sample shapes, a list per family of
/// samples, the families), copied verbatim: the reference the new lowering's output is compared against.
fn nested_lowering<R>(families: &[Family], f: impl FnOnce(&[FamilyIn<'_>]) -> R) -> R {
    fn shape<'f>(
        family: &'f Family,
        sample_name: &str,
        labels: &'f [(String, String)],
    ) -> (u32, f64, Vec<(&'f str, &'f str)>) {
        let suffix = sample_name.strip_prefix(family.name.as_str()).unwrap_or("");
        let coordinate = |key: &str| {
            labels
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| export_pump::number(v))
        };
        let (role, bound, drop) = match suffix {
            "_bucket" => (
                x::SAMPLE_BUCKET,
                coordinate("le").unwrap_or(f64::NAN),
                Some("le"),
            ),
            "_sum" => (x::SAMPLE_SUM, f64::NAN, None),
            "_count" => (x::SAMPLE_COUNT, f64::NAN, None),
            _ if export_pump::family_kind(family.kind) == x::FAMILY_SUMMARY => {
                match coordinate("quantile") {
                    Some(q) => (x::SAMPLE_QUANTILE, q, Some("quantile")),
                    None => (x::SAMPLE_VALUE, f64::NAN, None),
                }
            }
            _ => (x::SAMPLE_VALUE, f64::NAN, None),
        };
        let kept = labels
            .iter()
            .filter(|(k, _)| Some(k.as_str()) != drop)
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        (role, bound, kept)
    }
    type Shape<'a> = (u32, f64, Vec<(&'a str, &'a str)>);
    let shapes: Vec<Vec<Shape<'_>>> = families
        .iter()
        .map(|fam| {
            fam.samples
                .iter()
                .map(|s| shape(fam, &s.name, &s.labels))
                .collect()
        })
        .collect();
    let samples: Vec<Vec<busbar_ports::export::SampleIn<'_>>> = families
        .iter()
        .zip(&shapes)
        .map(|(fam, shapes)| {
            fam.samples
                .iter()
                .zip(shapes)
                .map(
                    |(s, (role, bound, labels))| busbar_ports::export::SampleIn {
                        value: export_pump::number(&s.value),
                        bound: *bound,
                        ts_ms: 0,
                        role: *role,
                        labels,
                    },
                )
                .collect()
        })
        .collect();
    let snapshot: Vec<FamilyIn<'_>> = families
        .iter()
        .zip(&samples)
        .map(|(fam, samples)| FamilyIn {
            kind: export_pump::family_kind(fam.kind),
            name: &fam.name,
            help: fam.help.as_deref().unwrap_or(""),
            samples,
        })
        .collect();
    f(&snapshot)
}

/// Every shape the lowering distinguishes: each family kind (untyped renders as a gauge), help absent and
/// present, a family with no samples, samples with no labels, `le` and `quantile` coordinates first, middle and
/// last, a coordinate on a sample that does not drop it, a repeated coordinate key, a summary sample without a
/// quantile, a sample name outside its family's prefix, and values that are spaced, signed, infinite or not
/// numbers.
fn lowering_fixtures() -> Vec<Family> {
    let kind = |w: &str| busbar_contract::export_calls::kind_of(w).unwrap();
    let sample = |name: &str, labels: &[(&str, &str)], value: &str| Sample {
        name: name.into(),
        labels: labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        value: value.into(),
    };
    let family = |name: &str, help: Option<&str>, kind: u8, samples: Vec<Sample>| Family {
        name: name.into(),
        help: help.map(Into::into),
        unit: None,
        kind,
        samples,
    };
    vec![
        family(
            "requests_total",
            Some("requests served"),
            kind("counter"),
            vec![
                sample("requests_total", &[("route", "a"), ("code", "200")], "12"),
                sample("requests_total", &[], " 3 "),
                sample("requests_total", &[("le", "1"), ("route", "b")], "-0"),
            ],
        ),
        family("empty", None, kind("gauge"), Vec::new()),
        family(
            "temp",
            None,
            kind("gauge"),
            vec![
                sample("temp", &[("zone", "x")], "+Inf"),
                sample("temp", &[("zone", "y")], "NaN"),
                sample("temp", &[("zone", "z")], "not a number"),
            ],
        ),
        family(
            "lat",
            Some("latency"),
            kind("histogram"),
            vec![
                sample("lat_bucket", &[("le", "0.1"), ("route", "r")], "1"),
                sample(
                    "lat_bucket",
                    &[("route", "r"), ("le", "0.5"), ("m", "GET")],
                    "3",
                ),
                sample("lat_bucket", &[("route", "r"), ("le", "+Inf")], "4"),
                sample("lat_bucket", &[("route", "r")], "4"),
                sample("lat_bucket", &[("le", "1"), ("le", "2")], "5"),
                sample("lat_sum", &[("route", "r"), ("le", "9")], "1.25"),
                sample("lat_count", &[("route", "r")], "4"),
            ],
        ),
        family(
            "rpc",
            Some(""),
            kind("summary"),
            vec![
                sample("rpc", &[("quantile", "0.5"), ("svc", "s")], "0.2"),
                sample("rpc", &[("svc", "s"), ("quantile", "0.99")], "0.9"),
                sample("rpc", &[("svc", "s")], "0.4"),
                sample("rpc_sum", &[("svc", "s"), ("quantile", "1")], "7"),
                sample("rpc_count", &[], "9"),
            ],
        ),
        family(
            "raw",
            Some("untyped"),
            kind("untyped"),
            vec![
                sample("raw", &[("quantile", "0.5")], "1e3"),
                sample("other_name", &[("le", "1")], "2"),
            ],
        ),
    ]
}

#[test]
fn the_flat_lowering_lends_the_port_what_the_nested_lowering_did() {
    let families = lowering_fixtures();
    let before = nested_lowering(&families, lent);
    let after = export_pump::with_snapshot(&families, lent);
    assert_eq!(after, before);
    assert_eq!(after.len(), 6);
    assert_eq!(
        after.iter().map(|f| f.3.len()).sum::<usize>(),
        20,
        "every sample reaches the port"
    );
    // Each prefix of the families, and none: a family's run of samples never borrows its neighbour's.
    for n in 0..=families.len() {
        assert_eq!(
            export_pump::with_snapshot(&families[..n], lent),
            nested_lowering(&families[..n], lent)
        );
    }
    for one in &families {
        let one = std::slice::from_ref(one);
        assert_eq!(
            export_pump::with_snapshot(one, lent),
            nested_lowering(one, lent)
        );
    }
}

#[test]
fn the_flat_lowering_reaches_the_port_through_scrape_and_render_scope() {
    let (port, _rx) = Double::new(&[x::STREAM_METRICS]);
    let door = open(port.clone(), Disk::at(0).bound());
    let families = lowering_fixtures();
    assert_eq!(door.scrape(&families).unwrap(), b"rendered");
    let served = door
        .render_scope(x::SCOPE_METRICS, &families)
        .expect("renders");
    assert_eq!(served.body, b"rendered");
    let expected: Vec<Rendered> = nested_lowering(&families, |snapshot| {
        snapshot
            .iter()
            .map(|f| {
                (
                    x::SCOPE_METRICS,
                    f.name.to_string(),
                    f.kind,
                    f.samples
                        .iter()
                        .map(|s| {
                            (
                                s.role,
                                s.value,
                                s.bound,
                                s.labels
                                    .iter()
                                    .map(|(k, v)| (k.to_string(), v.to_string()))
                                    .collect(),
                            )
                        })
                        .collect(),
                )
            })
            .collect()
    });
    let seen = port.rendered.lock().unwrap();
    assert_eq!(
        seen.len(),
        2 * expected.len(),
        "one scrape, one scope render"
    );
    let bits = |r: &[Rendered]| {
        r.iter()
            .map(|(scope, name, kind, samples)| {
                (
                    *scope,
                    name.clone(),
                    *kind,
                    samples
                        .iter()
                        .map(|(role, value, bound, labels)| {
                            (*role, value.to_bits(), bound.to_bits(), labels.clone())
                        })
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(bits(&seen[..expected.len()]), bits(&expected));
    assert_eq!(bits(&seen[expected.len()..]), bits(&expected));
}

#[test]
fn each_attempt_lends_the_tail_not_yet_accepted() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    let (release, gate) = channel();
    *port.gate.lock().unwrap() = Some(gate);
    // "x" is acked whole. The set {a, b, c, d}: 1 appended verbatim, then a failure, then 1 acked, then the rest.
    port.answer(Ok(Delivered::Acked {
        accepted: 1,
        custody: ACCEPTED,
    }));
    port.answer(Ok(Delivered::Append {
        dest: 0,
        bytes: None,
        accepted: 1,
    }));
    port.answer(Err(PortError::Failed {
        code: 1,
        text: "down".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }));
    port.answer(Ok(Delivered::Acked {
        accepted: 1,
        custody: ACCEPTED,
    }));
    let disk = Disk::at(0);
    let door = open(port, disk.bound());
    send(&door, x::STREAM_LOGS, "x");
    let _ = next(&rx); // the pump is held inside this call
    for line in ["a", "b", "c", "d"] {
        send(&door, x::STREAM_LOGS, line);
    }
    release.send(()).unwrap();
    let lines = |c: &Call| c.lines.clone();
    let set = next(&rx);
    assert_eq!(
        lines(&set),
        vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]
    );
    assert_eq!(set.attempt, 1);
    let after_append = next(&rx);
    assert_eq!(
        lines(&after_append),
        vec![b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]
    );
    assert_eq!(after_append.attempt, 2);
    assert_ne!(after_append.delivery, set.delivery);
    let resent = next(&rx);
    assert_eq!(
        resent.lines, after_append.lines,
        "a resend lends the same tail"
    );
    assert_eq!(resent.delivery, after_append.delivery);
    assert_eq!(resent.attempt, 3);
    // Out of attempts after the third send: c and d are dropped, never sent again.
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    assert_eq!(disk.appended(), b"a\n");
    assert_eq!(door.delivered(), 3, "x, a and b");
    assert_eq!(door.dropped(), 2);
}

#[test]
fn a_terminal_limit_failure_is_not_reoffered() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Err(PortError::Failed {
        code: busbar_plugin_sdk::fail::failed::F_LIMIT,
        text: "limit".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }));
    let door = open(port, Disk::at(0).bound());
    let lines = [super::Line {
        stream: x::STREAM_LOGS as u8,
        bytes: busbar_contract::secure::SecureVec::from(b"limit-line".to_vec()),
        _hold: Box::new(()),
    }];
    // Drive the production delivery loop synchronously: no sleeps or timeout-based
    // assertion can hide a late retry, and the background queue stays empty.
    door.shared.deliver_set(x::STREAM_LOGS as u8, &lines);
    assert_eq!(next(&rx).attempt, 1);
    assert!(
        rx.try_recv().is_err(),
        "F_LIMIT is terminal, never a resend"
    );
    assert_eq!(door.dropped(), 1);
    assert_eq!(door.delivered(), 0);
}

#[test]
fn draining_rejects_new_lines_and_finishes_the_accepted_queue() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    let (release, gate) = channel();
    *port.gate.lock().unwrap() = Some(gate);
    let door = open(port, Disk::at(0).bound());
    send(&door, x::STREAM_LOGS, "first");
    let _ = next(&rx);
    send(&door, x::STREAM_LOGS, "queued");
    let deadline = std::time::Instant::now() + WAIT;
    door.begin_drain(deadline);
    assert_eq!(
        door.deliver(x::STREAM_LOGS as u8, b"late".to_vec(), Box::new(())),
        Queued::Shed
    );
    release.send(()).unwrap();
    let report = door.stop_until(deadline);
    assert!(report.worker_stopped);
    assert_eq!((report.queued, report.in_flight, report.dropped), (0, 0, 1));
    assert_eq!(door.delivered(), 2);
    assert_eq!(next(&rx).lines, vec![b"queued".to_vec()]);
    assert!(rx.try_recv().is_err());
}

#[test]
fn stop_cancels_a_pending_call_without_an_unbounded_join() {
    struct Released(Sender<()>);
    impl Drop for Released {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }
    let (mut port, calls) = Double::new(&[x::STREAM_LOGS]);
    Arc::get_mut(&mut port).unwrap().pending = true;
    let (door, observer) = observed(port, Disk::at(0).bound());
    door.start().unwrap();
    let (released, custody) = channel();
    assert_eq!(
        door.deliver(
            x::STREAM_LOGS as u8,
            b"held".to_vec(),
            Box::new(Released(released))
        ),
        Queued::Queued
    );
    let _ = next(&calls);
    let began = std::time::Instant::now();
    let _ = door.stop_until(began + Duration::from_millis(20));
    assert!(
        began.elapsed() < WAIT,
        "shutdown is bounded even when deliver stays pending"
    );
    custody
        .recv_timeout(WAIT)
        .expect("cancellation releases custody");
    let report = door.stop_until(std::time::Instant::now() + WAIT);
    assert_eq!(report.dropped, 1);
    assert_eq!(door.delivered(), 0);
    assert_eq!(
        observer.0.lock().unwrap().as_slice(),
        &[busbar_contract::export_calls::ExportObservation::Dropped {
            reason: busbar_contract::export_calls::ExportDropReason::Stopped,
            lines: 1,
        },]
    );
    assert!(calls.try_recv().is_err(), "no offer after cancellation");
}

#[test]
fn stop_interrupts_a_long_retry_after_without_another_offer() {
    struct Released(Sender<()>);
    impl Drop for Released {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Err(PortError::Failed {
        code: 1,
        text: "retry later".into(),
        retry_after_s: Some(300),
        backend_status: None,
        error: None,
    }));
    let door = open(port, Disk::at(0).bound());
    let (released, custody) = channel();
    assert_eq!(
        door.deliver(
            x::STREAM_LOGS as u8,
            b"held".to_vec(),
            Box::new(Released(released))
        ),
        Queued::Queued
    );
    let first = next(&calls);
    assert_eq!(first.attempt, 1);
    let began = Instant::now();
    let report = door.stop_until(began + Duration::from_millis(20));
    assert!(
        began.elapsed() < WAIT,
        "Retry-After cannot extend the shutdown deadline"
    );
    assert!(!report.clean(), "the accepted line was not delivered");
    custody
        .recv_timeout(WAIT)
        .expect("the interrupted retry releases its retained custody");
    assert_eq!(door.delivered(), 0);
    assert!(
        calls.try_recv().is_err(),
        "stopping cannot reoffer the failed delivery"
    );
}

#[test]
fn a_later_stop_request_cannot_extend_the_first_deadline() {
    let (mut port, calls) = Double::new(&[x::STREAM_LOGS]);
    Arc::get_mut(&mut port).unwrap().pending = true;
    let door = open(port, Disk::at(0).bound());
    send(&door, x::STREAM_LOGS, "held");
    let _ = next(&calls);
    let first = std::time::Instant::now();
    door.begin_drain(first);
    let report = door.stop_until(first + WAIT);
    assert!(first.elapsed() < Duration::from_secs(1));
    assert!(
        !report.clean(),
        "deadline loss must not look like a clean drain"
    );
}

#[test]
fn declared_scopes_are_get_routes_before_the_pump_starts() {
    use busbar_contract::route::{RouteAuth, RouteMethod};
    let (mut port, _) = Double::new(&[x::STREAM_METRICS]);
    Arc::get_mut(&mut port).unwrap().scopes.push(ScopeInfo {
        scope: x::SCOPE_HOOKS,
        path: "/observations/hooks".into(),
    });
    let door = PortDoor::prepare(
        "observations",
        port,
        Disk::at(0).bound(),
        &InstanceLimits::default(),
        Arc::new(Observations::default()),
        clock(),
    );
    let paths: Vec<_> = door
        .routes()
        .iter()
        .map(|route| route.path.as_str())
        .collect();
    assert_eq!(paths, ["/metrics", "/observations/hooks"]);
    assert!(door
        .routes()
        .iter()
        .all(|route| { route.method == RouteMethod::Get && route.auth == RouteAuth::Admin }));
    assert_eq!(door.public_routes(), ["/metrics", "/observations/hooks"]);
    assert!(
        door.pump.lock().unwrap().is_none(),
        "route assembly never starts the delivery worker"
    );
}

#[derive(Default)]
struct Observations(Mutex<Vec<busbar_contract::export_calls::ExportObservation>>);

impl busbar_contract::export_calls::ExportObserver for Observations {
    fn observe(&self, event: busbar_contract::export_calls::ExportObservation) {
        self.0.lock().unwrap().push(event);
    }
}

fn observed(port: Arc<Double>, disk: Arc<BoundDisk>) -> (Arc<PortDoor>, Arc<Observations>) {
    let observer = Arc::new(Observations::default());
    let door = PortDoor::prepare(
        "observed",
        port,
        disk,
        &InstanceLimits::default(),
        observer.clone(),
        clock(),
    );
    (door, observer)
}

fn retained_lines(n: usize) -> Vec<super::Line> {
    (0..n)
        .map(|_| super::Line {
            stream: x::STREAM_LOGS as u8,
            bytes: busbar_contract::secure::SecureVec::from(b"line".to_vec()),
            _hold: Box::new(()),
        })
        .collect()
}

#[test]
fn rng_failure_never_offers_a_fabricated_delivery_and_can_recover() {
    use busbar_contract::export_calls::{ExportDropReason, ExportObservation};
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    let (door, observer) = observed(port, Disk::at(0).bound());
    let counter = std::sync::OnceLock::new();
    door.shared
        .deliver_set_with(x::STREAM_LOGS as u8, &retained_lines(2), || {
            super::mint_delivery_with(&counter, || Err(busbar_contract::crypto::RngError))
        });
    assert!(
        calls.try_recv().is_err(),
        "no sink call without a random delivery id"
    );
    assert!(
        counter.get().is_none(),
        "a failed seed must not poison recovery"
    );
    assert_eq!(door.delivered(), 0);
    assert_eq!(door.dropped(), 2);
    for level in [x::CUSTODY_ACCEPTED, x::CUSTODY_DURABLE, x::CUSTODY_INDEXED] {
        assert_eq!(
            door.custody_total(x::STREAM_LOGS, level),
            0,
            "an entropy refusal cannot manufacture custody at level {level}"
        );
    }
    assert_eq!(
        observer.0.lock().unwrap().as_slice(),
        &[ExportObservation::Dropped {
            reason: ExportDropReason::Refused,
            lines: 2,
        }]
    );
    door.shared
        .deliver_set_with(x::STREAM_LOGS as u8, &retained_lines(1), || {
            super::mint_delivery_with(&counter, || Ok(731))
        });
    assert_eq!(next(&calls).delivery, 731);
    assert_eq!(door.delivered(), 1);
}

/// Pins PT1 ruling (c) on EXPORT-EVENTS-REFUSED: an `events` line set answered REFUSED, F_LIMIT or an id-mint
/// failure is dropped and counted as `refused` (never kept or re-offered: the audit row was stored first, so the
/// export loses a copy, not the record), and the instance's one queue and pump still deliver the next set of
/// another stream.
#[test]
fn a_refused_events_set_is_dropped_counted_and_the_next_stream_still_delivers() {
    use busbar_contract::export_calls::{ExportDropReason, ExportObservation};
    let events = x::STREAM_EVENTS as u8;
    let (port, calls) = Double::new(&[x::STREAM_EVENTS, x::STREAM_LOGS]);
    port.answer(Err(denied()));
    port.answer(Err(failed(busbar_plugin_sdk::fail::failed::F_LIMIT)));
    let (door, observer) = observed(port, Disk::at(0).bound());
    // An id-mint failure: the set is never offered.
    let minted = [super::Line {
        stream: events,
        bytes: SecureVec::from(b"{\"e\":\"mint\"}".to_vec()),
        _hold: Box::new(()),
    }];
    door.shared
        .deliver_set_with(events, &minted, || Err(busbar_contract::crypto::RngError));
    assert!(calls.try_recv().is_err(), "no offer without a delivery id");
    door.start().expect("the pump starts");
    // REFUSED, then F_LIMIT: each is offered once and never again.
    send(&door, x::STREAM_EVENTS, "{\"e\":\"refused\"}");
    let refused = next(&calls);
    assert_eq!((refused.stream, refused.attempt), (x::STREAM_EVENTS, 1));
    send(&door, x::STREAM_EVENTS, "{\"e\":\"limit\"}");
    let limited = next(&calls);
    assert_eq!((limited.stream, limited.attempt), (x::STREAM_EVENTS, 1));
    assert_eq!(limited.lines, vec![b"{\"e\":\"limit\"}".to_vec()]);
    // The next set of another stream goes through the same queue and pump.
    send(&door, x::STREAM_LOGS, "after");
    let after = next(&calls);
    assert_eq!(after.stream, x::STREAM_LOGS);
    assert_eq!(after.lines, vec![b"after".to_vec()]);
    assert!(door.stop_until(Instant::now() + WAIT).clean());
    assert!(calls.try_recv().is_err(), "no refused set is re-offered");
    assert_eq!(door.dropped(), 3, "each refused events line is counted");
    assert_eq!(door.delivered(), 1);
    assert_eq!(door.custody_total(x::STREAM_LOGS, x::CUSTODY_ACCEPTED), 1);
    assert_eq!(door.custody_total(x::STREAM_EVENTS, x::CUSTODY_ACCEPTED), 0);
    let drops: Vec<_> = observer
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|event| matches!(event, ExportObservation::Dropped { .. }))
        .copied()
        .collect();
    assert_eq!(
        drops,
        vec![
            ExportObservation::Dropped {
                reason: ExportDropReason::Refused,
                lines: 1,
            };
            3
        ]
    );
}

#[test]
fn observer_records_exact_accepted_prefixes_and_terminal_remainder() {
    use busbar_contract::export_calls::{ExportCustodyLevel, ExportDropReason, ExportObservation};
    use busbar_contract::export_stream::ExportStream;
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Ok(Delivered::Acked {
        accepted: 1,
        custody: ACCEPTED,
    }));
    port.answer(Err(PortError::Failed {
        code: busbar_plugin_sdk::fail::failed::F_LIMIT,
        text: "private".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }));
    let (door, observer) = observed(port, Disk::at(0).bound());
    door.shared
        .deliver_set(x::STREAM_LOGS as u8, &retained_lines(3));
    assert_eq!(
        observer.0.lock().unwrap().as_slice(),
        &[
            ExportObservation::Custody {
                stream: ExportStream::Logs,
                level: ExportCustodyLevel::Accepted,
                lines: 1
            },
            ExportObservation::Dropped {
                reason: ExportDropReason::Refused,
                lines: 2
            },
        ]
    );
    assert_eq!(door.delivered(), 1);
    assert_eq!(door.dropped(), 2);
    assert_eq!(next(&calls).lines.len(), 3);
    assert_eq!(next(&calls).lines.len(), 2);
    assert!(calls.try_recv().is_err());
}

#[test]
fn observer_separates_capture_integrity_queue_full_and_stopped() {
    use busbar_contract::export_calls::{ExportDropReason, ExportLossKind, ExportObservation};
    let (port, _) = Double::new(&[x::STREAM_LOGS]);
    let (door, observer) = observed(port, Disk::at(0).bound());
    door.shed(ExportLossKind::CaptureRefused);
    door.shed(ExportLossKind::IntegrityFailed);
    assert_eq!(
        door.deliver(x::STREAM_METRICS as u8, vec![], Box::new(())),
        Queued::Shed
    );
    for _ in 0..super::MAX_QUEUED_LINES {
        send(&door, x::STREAM_LOGS, "line");
    }
    assert_eq!(
        door.deliver(x::STREAM_LOGS as u8, vec![], Box::new(())),
        Queued::Shed
    );
    door.begin_drain(Instant::now());
    assert_eq!(
        door.deliver(x::STREAM_LOGS as u8, vec![], Box::new(())),
        Queued::Shed
    );
    assert_eq!(
        observer.0.lock().unwrap().as_slice(),
        &[
            ExportObservation::CaptureRefused,
            ExportObservation::IntegrityFailed,
            ExportObservation::CaptureRefused,
            ExportObservation::Dropped {
                reason: ExportDropReason::QueueFull,
                lines: 1
            },
            ExportObservation::Dropped {
                reason: ExportDropReason::Stopped,
                lines: 1
            },
        ]
    );
    assert_eq!(
        door.dropped(),
        2,
        "capture/integrity failures are not dropped lines"
    );
    drop(door);
    assert_eq!(
        observer.0.lock().unwrap().last(),
        Some(&ExportObservation::Dropped {
            reason: ExportDropReason::Stopped,
            lines: super::MAX_QUEUED_LINES as u64,
        })
    );
}

#[test]
fn observer_append_acknowledges_only_successful_disk_custody() {
    use busbar_contract::export_calls::{ExportCustodyLevel, ExportDropReason, ExportObservation};
    use busbar_contract::export_stream::ExportStream;
    for foreign in [false, true] {
        let (port, _) = Double::new(&[x::STREAM_LOGS]);
        port.answer(Ok(Delivered::Append {
            dest: 7,
            bytes: None,
            accepted: 2,
        }));
        let disk = if foreign {
            Disk::foreign()
        } else {
            Disk::at(7)
        };
        let (door, observer) = observed(port, disk.bound());
        door.shared
            .deliver_set(x::STREAM_LOGS as u8, &retained_lines(2));
        let expected = if foreign {
            ExportObservation::Dropped {
                reason: ExportDropReason::ForeignDestination,
                lines: 2,
            }
        } else {
            ExportObservation::Custody {
                stream: ExportStream::Logs,
                level: ExportCustodyLevel::Accepted,
                lines: 2,
            }
        };
        assert_eq!(observer.0.lock().unwrap().as_slice(), &[expected]);
    }
}

#[test]
fn observer_maps_only_canonical_positive_wire_custody() {
    use busbar_contract::export_calls::{ExportCustodyLevel, ExportObservation};
    use busbar_contract::export_stream::ExportStream;
    let (port, _) = Double::new(&[x::STREAM_LOGS]);
    let (door, observer) = observed(port, Disk::at(0).bound());
    for wire in [x::CUSTODY_NONE, x::CUSTODY_INDEXED + 1, u32::MAX] {
        door.shared.count_custody(x::STREAM_LOGS as u8, wire, 1);
    }
    assert!(observer.0.lock().unwrap().is_empty());
    let levels = [
        (
            x::CUSTODY_ACCEPTED,
            ExportCustodyLevel::Accepted,
            "accepted",
        ),
        (x::CUSTODY_DURABLE, ExportCustodyLevel::Durable, "durable"),
        (x::CUSTODY_INDEXED, ExportCustodyLevel::Indexed, "indexed"),
    ];
    for (wire, level, label) in levels {
        door.shared.count_custody(x::STREAM_LOGS as u8, wire, 1);
        assert_eq!(door.custody_total(x::STREAM_LOGS, wire), 1);
        assert_eq!(level.as_str(), label);
    }
    assert_eq!(
        *observer.0.lock().unwrap(),
        levels.map(|(_, level, _)| ExportObservation::Custody {
            stream: ExportStream::Logs,
            level,
            lines: 1,
        })
    );
}

#[test]
fn observer_ignores_zero_and_invalid_custody_levels() {
    use busbar_contract::export_calls::{ExportCustodyLevel, ExportObservation};
    use busbar_contract::export_stream::ExportStream;
    let (port, _) = Double::new(&[x::STREAM_LOGS]);
    let (door, observer) = observed(port, Disk::at(0).bound());
    for level in [0, 4, u32::MAX] {
        door.shared.count_custody(x::STREAM_LOGS as u8, level, 1);
    }
    door.shared
        .count_custody(x::STREAM_LOGS as u8, x::CUSTODY_ACCEPTED, 0);
    door.shared
        .count_custody(x::STREAM_LOGS as u8, x::CUSTODY_INDEXED, 2);
    assert_eq!(
        observer.0.lock().unwrap().as_slice(),
        &[ExportObservation::Custody {
            stream: ExportStream::Logs,
            level: ExportCustodyLevel::Indexed,
            lines: 2
        },]
    );
    assert_eq!(door.custody_total(x::STREAM_LOGS, 0), 0);
}

#[test]
fn observer_reports_stopping_inflight_bytes_once() {
    use busbar_contract::export_calls::{ExportDropReason, ExportObservation};
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    let (door, observer) = observed(port, Disk::at(0).bound());
    door.begin_drain(Instant::now());
    door.shared
        .deliver_set(x::STREAM_LOGS as u8, &retained_lines(2));
    assert!(calls.try_recv().is_err());
    assert_eq!(
        observer.0.lock().unwrap().as_slice(),
        &[ExportObservation::Dropped {
            reason: ExportDropReason::Stopped,
            lines: 2
        },]
    );
}

#[test]
fn observer_records_one_drop_after_zero_ack_exhausts_attempts() {
    use busbar_contract::export_calls::{ExportDropReason, ExportObservation};
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    for _ in 0..super::DELIVER_ATTEMPTS {
        port.answer(Ok(Delivered::Acked {
            accepted: 0,
            custody: ACCEPTED,
        }));
    }
    let (door, observer) = observed(port, Disk::at(0).bound());
    door.shared
        .deliver_set(x::STREAM_LOGS as u8, &retained_lines(2));
    assert_eq!(
        observer.0.lock().unwrap().as_slice(),
        &[ExportObservation::Dropped {
            reason: ExportDropReason::AttemptsExhausted,
            lines: 2
        },]
    );
    let attempts: Vec<_> = calls.try_iter().collect();
    assert_eq!(attempts.len(), super::DELIVER_ATTEMPTS as usize);
    assert!(attempts
        .iter()
        .all(|call| call.delivery == attempts[0].delivery));
    assert_eq!(door.delivered(), 0);
    assert_eq!(door.dropped(), 2);
}

/// One FAILED answer of `code`, with no Retry-After.
fn failed(code: u32) -> PortError {
    PortError::Failed {
        code,
        text: "the backend is down".into(),
        retry_after_s: None,
        backend_status: None,
        error: None,
    }
}

/// An observed door over a manual host clock (the pump's waits and the breaker's seconds both read it).
fn on_manual_clock(
    port: Arc<Double>,
) -> (
    Arc<PortDoor>,
    Arc<Observations>,
    busbar_contract::clock::Manual,
) {
    let (clock, manual) =
        busbar_contract::clock::HostClock::manual(busbar_contract::clock::Reading {
            wall_ns: 1_700_000_000_000_000_000,
            mono_ns: 1_000_000_000_000,
        });
    let observer = Arc::new(Observations::default());
    let door = PortDoor::prepare(
        "breaker",
        port,
        Disk::at(0).bound(),
        &InstanceLimits::default(),
        observer.clone(),
        clock,
    );
    (door, observer, manual)
}

/// Moves a manual clock 1 s every 25 ms and wakes the pump's resend wait, until dropped. A resend wait here is
/// at most 500 ms, so it ends on the next tick; the breaker's cooldown (at least 270 s) needs over 6 s of ticks.
struct Ticker {
    run: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Ticker {
    fn start(door: &PortDoor, manual: &busbar_contract::clock::Manual) -> Self {
        let run = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (shared, manual, going) = (Arc::clone(&door.shared), manual.clone(), run.clone());
        let thread = std::thread::spawn(move || {
            while going.load(Ordering::Acquire) {
                manual.advance(Duration::from_secs(1));
                {
                    let _queue = shared.lock();
                    shared.wake.notify_all();
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        });
        Self {
            run,
            thread: Some(thread),
        }
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.run.store(false, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn dropped_lines(
    observer: &Observations,
) -> Vec<(busbar_contract::export_calls::ExportDropReason, u64)> {
    observer
        .0
        .lock()
        .unwrap()
        .iter()
        .filter_map(|event| match event {
            busbar_contract::export_calls::ExportObservation::Dropped { reason, lines } => {
                Some((*reason, *lines))
            }
            _ => None,
        })
        .collect()
}

/// IF §8.5 round 33, §49: five consecutive FAILED answers open the instance's breaker; a later set is not offered
/// to the sink until the cooldown ends, then one half-open probe goes out and a delivered answer closes it.
#[test]
fn a_failing_sink_is_backed_off_by_the_breaker_not_called_every_set() {
    use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    for _ in 0..3 * super::DELIVER_ATTEMPTS {
        port.answer(Err(failed(F_UNAVAILABLE)));
    }
    let (door, observer, manual) = on_manual_clock(Arc::clone(&port));
    {
        let _ticking = Ticker::start(&door, &manual);
        for _ in 0..3 {
            door.shared
                .deliver_set(x::STREAM_LOGS as u8, &retained_lines(1));
        }
    }
    assert_eq!(
        calls.try_iter().count(),
        crate::export::delivery::BREAKER_OPENS_AFTER as usize,
        "the open breaker keeps the 6th..9th attempt off a failing sink"
    );
    assert_eq!(door.delivered(), 0);
    assert_eq!(door.dropped(), 3, "every set's line is dropped and counted");
    assert_eq!(
        dropped_lines(&observer).iter().map(|(_, n)| n).sum::<u64>(),
        3
    );

    port.script.lock().unwrap().clear();
    manual.advance(Duration::from_secs(super::RETRY_AFTER_CLAMP_S + 1));
    door.shared
        .deliver_set(x::STREAM_LOGS as u8, &retained_lines(1));
    assert_eq!(
        calls.try_iter().count(),
        1,
        "after the cooldown exactly one half-open probe reaches the sink"
    );
    assert_eq!(door.delivered(), 1);
    door.shared
        .deliver_set(x::STREAM_LOGS as u8, &retained_lines(1));
    assert_eq!(
        calls.try_iter().count(),
        1,
        "a delivered probe closes the breaker: the next set reaches the sink"
    );
    assert_eq!(door.delivered(), 2);
    assert_eq!(door.dropped(), 3);
}

/// F_BUSY is overload, not a dead backend: it never opens the breaker, so every attempt still reaches the sink.
#[test]
fn busy_answers_never_open_the_export_breaker() {
    use busbar_contract::export_calls::ExportDropReason;
    use busbar_plugin_sdk::fail::failed::F_BUSY;
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    for _ in 0..3 * super::DELIVER_ATTEMPTS {
        port.answer(Err(failed(F_BUSY)));
    }
    let (door, observer, manual) = on_manual_clock(Arc::clone(&port));
    {
        let _ticking = Ticker::start(&door, &manual);
        for _ in 0..3 {
            door.shared
                .deliver_set(x::STREAM_LOGS as u8, &retained_lines(1));
        }
    }
    assert_eq!(
        calls.try_iter().count(),
        3 * super::DELIVER_ATTEMPTS as usize,
        "F_BUSY answers never hold a set back from the sink"
    );
    assert_eq!(
        dropped_lines(&observer),
        [(ExportDropReason::AttemptsExhausted, 1); 3]
    );
    assert_eq!(door.delivered(), 0);
}

// DES-454 r3.1 §4 (core #454): the export swap seam. The kernel's export lane keeps one door; a credential
// rotation (and, reusing the seam, an export reload, #461) swaps the port and its disk lane under it together.

fn binding(port: Arc<Double>, disk: Arc<BoundDisk>) -> super::ExportBinding {
    super::ExportBinding { port, disk }
}

fn gated(port: &Double) -> Sender<()> {
    let (release, gate) = channel();
    *port.gate.lock().unwrap() = Some(gate);
    release
}

fn denied() -> PortError {
    PortError::Refused {
        code: busbar_plugin_sdk::fail::refused::R_DENIED,
        text: "the old credential was revoked".into(),
        error: None,
    }
}

fn no_drops(observer: &Observations) -> bool {
    !observer.0.lock().unwrap().iter().any(|event| {
        matches!(
            event,
            busbar_contract::export_calls::ExportObservation::Dropped { .. }
        )
    })
}

/// T5: the set in flight finishes on the old port; the queued lines and a racing `deliver` go to the successor,
/// each line once, in order.
#[test]
fn a_swap_delivers_the_set_in_flight_and_the_queue_once_in_order() {
    let (old, old_rx) = Double::new(&[x::STREAM_LOGS]);
    let (new, new_rx) = Double::new(&[x::STREAM_LOGS]);
    let release = gated(&old);
    let door = open(Arc::clone(&old), Disk::at(0).bound());
    send(&door, x::STREAM_LOGS, "a");
    assert_eq!(next(&old_rx).lines, vec![b"a".to_vec()]);
    send(&door, x::STREAM_LOGS, "b");
    let held = door.binding();
    let predecessor = door
        .swap_binding(&held, binding(Arc::clone(&new), Disk::at(0).bound()))
        .map_err(|(why, _)| why)
        .expect("the same shape swaps");
    assert!(Arc::ptr_eq(&predecessor, &held));
    send(&door, x::STREAM_LOGS, "c");
    release.send(()).unwrap();
    let mut seen = Vec::new();
    while seen.len() < 2 {
        seen.extend(next(&new_rx).lines);
    }
    assert_eq!(seen, vec![b"b".to_vec(), b"c".to_vec()]);
    assert!(old_rx.recv_timeout(Duration::from_millis(200)).is_err());
    assert_eq!((door.delivered(), door.dropped()), (3, 0));
}

/// T27 (owner Q5): a refusal from a binding the door no longer holds is not final. The next attempt goes to the
/// successor at once with the same delivery id; the old port gets no further call and nothing is dropped.
#[test]
fn the_attempt_after_a_swap_goes_to_the_successor_with_the_same_delivery() {
    let (old, old_rx) = Double::new(&[x::STREAM_LOGS]);
    let (new, new_rx) = Double::new(&[x::STREAM_LOGS]);
    old.answer(Err(denied()));
    let release = gated(&old);
    let (door, observer) = observed(Arc::clone(&old), Disk::at(0).bound());
    door.start().unwrap();
    send(&door, x::STREAM_LOGS, "a");
    let first = next(&old_rx);
    door.swap_binding(
        &door.binding(),
        binding(Arc::clone(&new), Disk::at(0).bound()),
    )
    .map_err(|(why, _)| why)
    .expect("swaps");
    release.send(()).unwrap();
    let retried = next(&new_rx);
    assert_eq!(retried.delivery, first.delivery);
    assert_eq!(retried.attempt, first.attempt + 1);
    assert_eq!(retried.lines, first.lines);
    assert!(old_rx.recv_timeout(Duration::from_millis(200)).is_err());
    assert!(no_drops(&observer));
    assert_eq!(door.delivered(), 1);
}

/// T6: after a swap, a scrape and a scope render are the successor's.
#[test]
fn scrape_and_render_scope_are_served_by_the_successor() {
    let (old, _) = Double::new(&[x::STREAM_METRICS]);
    let (new, _) = Double::new(&[x::STREAM_METRICS]);
    let door = open(Arc::clone(&old), Disk::at(0).bound());
    door.swap_binding(
        &door.binding(),
        binding(Arc::clone(&new), Disk::at(0).bound()),
    )
    .map_err(|(why, _)| why)
    .expect("swaps");
    let fam = Family {
        name: "up".into(),
        help: None,
        unit: None,
        kind: busbar_contract::export_calls::kind_of("gauge").unwrap(),
        samples: vec![Sample {
            name: "up".into(),
            labels: Vec::new(),
            value: "1".into(),
        }],
    };
    door.scrape(std::slice::from_ref(&fam)).expect("scrapes");
    door.render_scope(x::SCOPE_METRICS, std::slice::from_ref(&fam))
        .expect("renders");
    assert!(old.rendered.lock().unwrap().is_empty());
    assert_eq!(new.rendered.lock().unwrap().len(), 2);
}

/// T7: a successor of another shape is refused and handed back; the door keeps serving the old binding.
#[test]
fn a_successor_of_another_shape_is_refused_and_handed_back() {
    let (old, old_rx) = Double::new(&[x::STREAM_LOGS]);
    let door = open(Arc::clone(&old), Disk::at(0).bound());
    let held = door.binding();
    let (streams, _) = Double::new(&[x::STREAM_LOGS, x::STREAM_TRACES]);
    let (mut ceiling, _) = Double::new(&[x::STREAM_LOGS]);
    Arc::get_mut(&mut ceiling).unwrap().ceiling = Some(x::CUSTODY_DURABLE);
    let (mut span, _) = Double::new(&[x::STREAM_LOGS]);
    Arc::get_mut(&mut span).unwrap().span = true;
    let (mut scopes, _) = Double::new(&[x::STREAM_LOGS]);
    Arc::get_mut(&mut scopes).unwrap().scopes.clear();
    for successor in [streams, ceiling, span, scopes] {
        let refused = door
            .swap_binding(&held, binding(Arc::clone(&successor), Disk::at(0).bound()))
            .err()
            .expect("refused");
        assert_eq!(refused.0, super::SwapRefused::ShapeChanged);
        assert!(Arc::ptr_eq(
            &refused.1.port,
            &(successor as Arc<dyn ExportPort>)
        ));
    }
    assert!(Arc::ptr_eq(&door.binding(), &held));
    send(&door, x::STREAM_LOGS, "still-old");
    assert_eq!(next(&old_rx).lines, vec![b"still-old".to_vec()]);
}

/// A stale or draining swap is refused: the cell is fenced on the binding read and on the door's stop.
#[test]
fn a_stale_or_draining_swap_is_refused() {
    let (old, _) = Double::new(&[x::STREAM_LOGS]);
    let (first, _) = Double::new(&[x::STREAM_LOGS]);
    let (second, _) = Double::new(&[x::STREAM_LOGS]);
    let door = open(old, Disk::at(0).bound());
    let held = door.binding();
    door.swap_binding(&held, binding(first, Disk::at(0).bound()))
        .map_err(|(why, _)| why)
        .expect("swaps");
    let stale = door
        .swap_binding(&held, binding(Arc::clone(&second), Disk::at(0).bound()))
        .err()
        .expect("stale");
    assert_eq!(stale.0, super::SwapRefused::Superseded);
    door.begin_drain(Instant::now() + WAIT);
    let draining = door
        .swap_binding(&door.binding(), binding(second, Disk::at(0).bound()))
        .err()
        .expect("draining");
    assert_eq!(draining.0, super::SwapRefused::Stopping);
}

/// T25: an `Append` export writes through the successor's disk lane after the swap, port and disk together,
/// and keeps writing once the predecessor is gone.
#[test]
fn an_append_export_keeps_writing_after_a_swap_and_the_predecessor_closing() {
    let (old, old_rx) = Double::new(&[x::STREAM_LOGS]);
    let (new, new_rx) = Double::new(&[x::STREAM_LOGS]);
    let old_disk = Disk::at(0);
    let new_disk = Disk::at(0);
    let append = || {
        Ok(Delivered::Append {
            dest: 0,
            bytes: None,
            accepted: 1,
        })
    };
    old.answer(append());
    new.answer(append());
    new.answer(append());
    let door = open(Arc::clone(&old), old_disk.bound());
    send(&door, x::STREAM_LOGS, "before");
    next(&old_rx);
    let predecessor = door
        .swap_binding(&door.binding(), binding(new, new_disk.bound()))
        .map_err(|(why, _)| why)
        .expect("swaps");
    send(&door, x::STREAM_LOGS, "after");
    next(&new_rx);
    drop(predecessor);
    drop(old);
    send(&door, x::STREAM_LOGS, "closed");
    next(&new_rx);
    let deadline = Instant::now() + WAIT;
    while new_disk.appended() != b"after\nclosed\n" && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(old_disk.appended(), b"before\n");
    assert_eq!(new_disk.appended(), b"after\nclosed\n");
}

/// T32 (door side): once the attempt running on the predecessor ends, the pump holds no clone of it, so the
/// caller's copy is the last and its drop (the instance close) runs where the caller puts it, never on the pump.
#[test]
fn the_pump_releases_the_predecessor_once_its_attempt_ends() {
    let (old, old_rx) = Double::new(&[x::STREAM_LOGS]);
    let (new, new_rx) = Double::new(&[x::STREAM_LOGS]);
    let release = gated(&old);
    let door = open(old, Disk::at(0).bound());
    send(&door, x::STREAM_LOGS, "a");
    next(&old_rx);
    let predecessor = door
        .swap_binding(&door.binding(), binding(new, Disk::at(0).bound()))
        .map_err(|(why, _)| why)
        .expect("swaps");
    assert!(
        Arc::strong_count(&predecessor) > 1,
        "the pump's attempt holds it"
    );
    release.send(()).unwrap();
    send(&door, x::STREAM_LOGS, "b");
    next(&new_rx);
    let deadline = Instant::now() + WAIT;
    while Arc::strong_count(&predecessor) > 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(Arc::strong_count(&predecessor), 1);
}

/// Row 21 W1 (designer 2A 15:27): the audit stream is outside the dense D_STREAMS id space, so the pump (whose
/// stream is a `u8` STREAM_* id below STREAM_COUNT, `[_; STREAM_COUNT]` counters indexed by it) is never handed
/// it: no `u8` names it and no D_STREAMS mask yields it.
#[test]
fn the_pump_is_never_handed_the_audit_stream() {
    assert!(
        u8::try_from(x::STREAM_AUDIT).is_err(),
        "STREAM_AUDIT {} fits the pump's u8 stream id",
        x::STREAM_AUDIT
    );
    let flows = export_pump::stream_ids(u32::MAX);
    assert_eq!(flows.len(), x::STREAM_COUNT as usize);
    assert!(flows
        .iter()
        .all(|&s| u32::from(s) < x::STREAM_COUNT && u32::from(s) != x::STREAM_AUDIT));
}

/// PLUGIN-FAULT-POLICY v3 N7, export: while the export instance is OPEN its port answers `Quarantined` before the
/// plugin runs. The batch is counted lost through the existing loss accounting, never resent into the open
/// instance and never counted delivered.
#[test]
fn an_open_export_instance_counts_its_batch_lost() {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Err(PortError::Call(
        busbar_plugin_sdk::fail::CallError::Quarantined,
    )));
    let door = open(port, Disk::at(0).bound());
    let lines = [super::Line {
        stream: x::STREAM_LOGS as u8,
        bytes: busbar_contract::secure::SecureVec::from(b"open-line".to_vec()),
        _hold: Box::new(()),
    }];
    door.shared.deliver_set(x::STREAM_LOGS as u8, &lines);
    assert_eq!(next(&rx).attempt, 1);
    assert!(rx.try_recv().is_err(), "an open instance is not resent to");
    assert_eq!(door.dropped(), 1, "the batch is counted lost");
    assert_eq!(door.delivered(), 0);
}

// IF 12.21: a disk-lane fault is raised under the plugin's declared number, once per condition, and counted on
// every occurrence; the retry, drop and custody accounting around it is unchanged.

/// A fresh, empty directory under the temp dir for one disk-fault test.
fn fault_dir(name: &str) -> std::path::PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-export-pump-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Every event recorded while `body` ran on this thread, each rendered as `name=value` text.
fn captured(body: impl FnOnce()) -> Vec<String> {
    use tracing_subscriber::layer::{Context, SubscriberExt};

    #[derive(Clone, Default)]
    struct Events(Arc<Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Events {
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            struct Text(Vec<String>);
            impl tracing::field::Visit for Text {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0.push(format!("{}={value}", field.name()));
                }
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.push(format!("{}={value:?}", field.name()));
                }
            }
            let mut text = Text(Vec::new());
            event.record(&mut text);
            self.0.lock().unwrap().push(text.0.join(" "));
        }
    }

    let events = Events::default();
    let subscriber = tracing_subscriber::registry().with(events.clone());
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        body();
    });
    let seen = events.0.lock().unwrap();
    seen.clone()
}

#[test]
fn open_failure_raises_7074_once_and_counts_each_attempt() {
    use crate::export::disk_faults::DiskFault;
    use busbar_contract::export_calls::{ExportDropReason, ExportObservation};
    let dir = fault_dir("open");
    let file = dir.join("missing").join("log");
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    for _ in 0..super::DELIVER_ATTEMPTS {
        port.answer(Ok(Delivered::Append {
            dest: 0,
            bytes: None,
            accepted: 1,
        }));
    }
    let disk = Disk::bound_to(0, &file, 64, 2);
    let (door, observer) = observed(port, disk.bound());
    let seen = captured(|| {
        door.shared
            .deliver_set(x::STREAM_LOGS as u8, &retained_lines(1));
    });
    let path = file.to_str().unwrap();
    let raised: Vec<_> = seen
        .iter()
        .filter(|e| e.contains("BUSBAR-busbar-export-file-7074"))
        .collect();
    assert_eq!(raised.len(), 1, "one line per condition: {seen:?}");
    assert!(
        raised[0].contains(path),
        "the line names the path: {raised:?}"
    );
    // The OS words the lane reports for this open, as this platform renders them.
    let os = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)
        .unwrap_err()
        .to_string();
    // (The lane's bounded word set may be full in a long test process: then it says OS_REFUSED.)
    assert!(
        raised[0].contains(&format!("error={os}"))
            || raised[0].contains(&format!("error={}", crate::host_disk::OS_REFUSED)),
        "the line carries the OS words {os:?}: {raised:?}"
    );
    assert_eq!(
        calls.try_iter().count(),
        super::DELIVER_ATTEMPTS as usize,
        "every attempt was offered"
    );
    assert_eq!(
        door.shared.disk_faults.count(DiskFault::Open),
        u64::from(super::DELIVER_ATTEMPTS),
        "every attempt's open failure is counted"
    );
    assert_eq!(door.shared.disk_faults.count(DiskFault::Append), 0);
    assert_eq!(
        observer.0.lock().unwrap().as_slice(),
        &[ExportObservation::Dropped {
            reason: ExportDropReason::AttemptsExhausted,
            lines: 1
        }]
    );
    assert_eq!(door.dropped(), 1);
    assert_eq!(door.delivered(), 0);
    assert!(!file.exists(), "nothing was written");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn blocked_rotation_raises_7077_and_keeps_the_line() {
    use crate::export::disk_faults::DiskFault;
    let dir = fault_dir("rotate");
    let file = dir.join("log");
    let path = file.to_str().unwrap().to_owned();
    // Due for rotation at 1 MiB.
    let live = vec![b'x'; 1024 * 1024];
    std::fs::write(&file, &live).unwrap();
    // The host_disk_tests rotation block: with keep 2 the oldest slot is a non-empty directory, so the archive
    // shift, and with it the rename of the live file, fails without permission assumptions that vanish under
    // root. (A non-empty directory at `.1` alone would just be shifted to `.2` and the rename would succeed.)
    std::fs::write(format!("{path}.1"), b"previous\n").unwrap();
    let blocked = std::path::PathBuf::from(format!("{path}.2"));
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("sentinel"), b"retained").unwrap();
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Ok(Delivered::Append {
        dest: 0,
        bytes: None,
        accepted: 1,
    }));
    let disk = Disk::bound_to(0, &file, 1, 2);
    let (door, observer) = observed(port, disk.bound());
    let seen = captured(|| {
        door.shared
            .deliver_set(x::STREAM_LOGS as u8, &retained_lines(1));
    });
    let raised: Vec<_> = seen
        .iter()
        .filter(|e| e.contains("BUSBAR-busbar-export-file-7077"))
        .collect();
    assert_eq!(raised.len(), 1, "one rename line: {seen:?}");
    assert!(
        raised[0].contains(&path),
        "the line names the path: {raised:?}"
    );
    assert_eq!(door.shared.disk_faults.count(DiskFault::Rename), 1);
    assert_eq!(door.shared.disk_faults.count(DiskFault::Open), 0);
    assert_eq!(door.shared.disk_faults.count(DiskFault::Append), 0);
    assert_eq!(calls.try_iter().count(), 1, "a landed append is not resent");
    let mut expected = live;
    expected.extend_from_slice(b"line\n");
    assert!(
        std::fs::read(&file).unwrap() == expected,
        "the new line is appended to the live file"
    );
    assert_eq!(std::fs::read(format!("{path}.1")).unwrap(), b"previous\n");
    assert_eq!(door.custody_total(x::STREAM_LOGS, x::CUSTODY_ACCEPTED), 1);
    assert_eq!(door.delivered(), 1);
    assert_eq!(door.dropped(), 0);
    assert!(no_drops(&observer));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Every event recorded while `body` ran on this thread: its target and each field as (name, rendered value).
fn captured_fields(body: impl FnOnce()) -> Vec<(String, Vec<(String, String)>)> {
    use tracing_subscriber::layer::{Context, SubscriberExt};

    type Seen = Vec<(String, Vec<(String, String)>)>;

    #[derive(Clone, Default)]
    struct Events(Arc<Mutex<Seen>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Events {
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            struct Fields(Vec<(String, String)>);
            impl tracing::field::Visit for Fields {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    self.0.push((field.name().to_owned(), value.to_owned()));
                }
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.push((field.name().to_owned(), format!("{value:?}")));
                }
            }
            let mut fields = Fields(Vec::new());
            event.record(&mut fields);
            self.0
                .lock()
                .unwrap()
                .push((event.metadata().target().to_owned(), fields.0));
        }
    }

    let events = Events::default();
    let subscriber = tracing_subscriber::registry().with(events.clone());
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        body();
    });
    let seen = events.0.lock().unwrap();
    seen.clone()
}

/// Design review binding condition (FINISH-g8-export-file): the operator path and OS words are logged, and no
/// request byte, header or record content can reach a disk-fault line. Both the lane's own batch (the record
/// lines) and plugin-rendered APPEND bytes carry a marker; every disk-fault event is on the export-excluded
/// target, has exactly the bounded field set, and no field carries the marker.
#[test]
fn disk_fault_lines_carry_no_record_header_or_request_bytes() {
    const MARKER: &str = "g8-record-secret-7c1e";
    let record = format!("authorization: Bearer {MARKER} body={MARKER}");
    let marked = |n: usize| -> Vec<super::Line> {
        (0..n)
            .map(|_| super::Line {
                stream: x::STREAM_LOGS as u8,
                bytes: SecureVec::from(record.clone().into_bytes()),
                _hold: Box::new(()),
            })
            .collect()
    };
    let allowed = [
        "message", "diag", "instance", "path", "fault", "number", "error",
    ];
    let check = |seen: &[(String, Vec<(String, String)>)], number: &str| {
        let faults: Vec<_> = seen
            .iter()
            .filter(|(_, fields)| fields.iter().any(|(name, _)| name == "fault"))
            .collect();
        assert!(
            faults
                .iter()
                .any(|(_, fields)| fields.iter().any(|(n, v)| n == "number" && v == number)),
            "fault {number} was raised: {seen:?}"
        );
        for (target, fields) in faults {
            assert_eq!(target, crate::diagnostics::EXPORT_LOSS_TARGET, "{fields:?}");
            for (name, value) in fields {
                if name == "error" {
                    assert!(value.len() <= 256, "error words are bounded: {value:?}");
                    assert!(
                        !value.chars().any(char::is_control),
                        "error words are escaped: {value:?}"
                    );
                }
            }
            for (name, value) in fields {
                assert!(
                    allowed.contains(&name.as_str()),
                    "unexpected field {name}={value}"
                );
                assert!(
                    !value.contains(MARKER),
                    "record content reached field {name}: {value}"
                );
            }
        }
        for (_, fields) in seen {
            for (name, value) in fields {
                assert!(
                    !value.contains(MARKER),
                    "record content reached a log line: {name}={value}"
                );
            }
        }
    };

    // Open fault: the lane's batch of record lines is never written.
    let dir = fault_dir("no-bytes-open");
    let file = dir.join("missing").join("log");
    let (port, _calls) = Double::new(&[x::STREAM_LOGS]);
    for _ in 0..super::DELIVER_ATTEMPTS {
        port.answer(Ok(Delivered::Append {
            dest: 0,
            bytes: None,
            accepted: 1,
        }));
    }
    let disk = Disk::bound_to(0, &file, 64, 2);
    let (door, _observer) = observed(port, disk.bound());
    let seen = captured_fields(|| {
        door.shared.deliver_set(x::STREAM_LOGS as u8, &marked(1));
    });
    check(seen.as_slice(), "7074");
    std::fs::remove_dir_all(dir).unwrap();

    // Rotation fault: the plugin-rendered bytes land in the live file, never in the line.
    let dir = fault_dir("no-bytes-rotate");
    let file = dir.join("log");
    let path = file.to_str().unwrap().to_owned();
    std::fs::write(&file, vec![b'x'; 1024 * 1024]).unwrap();
    std::fs::write(format!("{path}.1"), b"previous\n").unwrap();
    let blocked = std::path::PathBuf::from(format!("{path}.2"));
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("sentinel"), b"retained").unwrap();
    let (port, _calls) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Ok(Delivered::Append {
        dest: 0,
        bytes: Some(format!("{record}\n").into_bytes()),
        accepted: 1,
    }));
    let disk = Disk::bound_to(0, &file, 1, 2);
    let (door, _observer) = observed(port, disk.bound());
    let seen = captured_fields(|| {
        door.shared.deliver_set(x::STREAM_LOGS as u8, &marked(1));
    });
    for number in ["7075", "7076"] {
        check(seen.as_slice(), number);
    }
    check(seen.as_slice(), "7077");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Doctor ruling (g8 O2): a rotation fault line (7075, 7076, 7077) carries the operating system's words in its
/// `error` field, never an empty one. (The plugin-facing receipt is unchanged: see `host_disk_tests`.)
#[test]
fn rotation_fault_lines_carry_the_os_words() {
    let dir = fault_dir("rotate-words");
    let file = dir.join("log");
    let path = file.to_str().unwrap().to_owned();
    std::fs::write(&file, vec![b'x'; 1024 * 1024]).unwrap();
    // keep 2 with a non-empty directory in the oldest slot: retention, shift and rename all fail.
    std::fs::write(format!("{path}.1"), b"previous\n").unwrap();
    let blocked = std::path::PathBuf::from(format!("{path}.2"));
    std::fs::create_dir(&blocked).unwrap();
    std::fs::write(blocked.join("sentinel"), b"retained").unwrap();
    let (port, _calls) = Double::new(&[x::STREAM_LOGS]);
    port.answer(Ok(Delivered::Append {
        dest: 0,
        bytes: None,
        accepted: 1,
    }));
    let disk = Disk::bound_to(0, &file, 1, 2);
    let (door, _observer) = observed(port, disk.bound());
    let seen = captured_fields(|| {
        door.shared
            .deliver_set(x::STREAM_LOGS as u8, &retained_lines(1));
    });
    for number in ["7075", "7076", "7077"] {
        let line = seen
            .iter()
            .find(|(_, f)| f.iter().any(|(n, v)| n == "number" && v == number))
            .unwrap_or_else(|| panic!("{number} was raised: {seen:?}"));
        let error = line
            .1
            .iter()
            .find(|(n, _)| n == "error")
            .map(|(_, v)| v.as_str());
        assert!(
            error.is_some_and(|e| !e.is_empty()),
            "{number} carries the OS words: {line:?}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Designer 2 (g8, point 3): a WRITE failure on every attempt (the disk is full) drops the lines with
/// `AttemptsExhausted`, which the export observer turns into `busbar_export_dropped_total` and the first-loss audit
/// row (`busbar` root tests `export_observer`: `export_first_loss_survives_churn_and_atomic_reservation_refusal`,
/// `actual_recorder_distinguishes_lines_occurrences_and_absolute_held`). `/dev/full` opens for append and fails every write
/// with ENOSPC.
#[cfg(target_os = "linux")]
#[test]
fn a_full_disk_counts_every_append_failure_and_drops_the_lines() {
    use crate::export::disk_faults::DiskFault;
    use busbar_contract::export_calls::{ExportDropReason, ExportObservation};
    let file = std::path::PathBuf::from("/dev/full");
    let (port, calls) = Double::new(&[x::STREAM_LOGS]);
    for _ in 0..super::DELIVER_ATTEMPTS {
        port.answer(Ok(Delivered::Append {
            dest: 0,
            bytes: None,
            accepted: 1,
        }));
    }
    let disk = Disk::bound_to(0, &file, 64, 2);
    let (door, observer) = observed(port, disk.bound());
    let seen = captured(|| {
        door.shared
            .deliver_set(x::STREAM_LOGS as u8, &retained_lines(1));
    });
    let raised: Vec<_> = seen
        .iter()
        .filter(|e| e.contains("BUSBAR-busbar-export-file-7073"))
        .collect();
    assert_eq!(raised.len(), 1, "one line per condition: {seen:?}");
    assert_eq!(calls.try_iter().count(), super::DELIVER_ATTEMPTS as usize);
    assert_eq!(
        door.shared.disk_faults.count(DiskFault::Append),
        u64::from(super::DELIVER_ATTEMPTS)
    );
    assert_eq!(
        observer.0.lock().unwrap().as_slice(),
        &[ExportObservation::Dropped {
            reason: ExportDropReason::AttemptsExhausted,
            lines: 1
        }]
    );
    assert_eq!(door.dropped(), 1);
    assert_eq!(door.delivered(), 0);
}

/// Queue `lines` on one stream before the pump starts, then start it and return the size of every line set it
/// delivered (and that nothing more was delivered).
fn delivered_set_sizes(lines: &[String]) -> Vec<usize> {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    let door = PortDoor::prepare(
        "batch",
        port,
        Disk::at(0).bound(),
        &InstanceLimits::default(),
        Arc::new(Observations::default()),
        clock(),
    );
    for line in lines {
        send(&door, x::STREAM_LOGS, line);
    }
    door.start().expect("publication starts the prepared pump");
    let (mut sizes, mut total) = (Vec::new(), 0);
    while total < lines.len() {
        let call = next(&rx);
        total += call.lines.len();
        sizes.push(call.lines.len());
    }
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
    assert!(door.stop_until(Instant::now() + WAIT).clean());
    sizes
}

#[test]
fn max_batch_lines_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::MAX_BATCH_LINES, 256);
    let lines = |n: usize| (0..n).map(|i| format!("l{i}")).collect::<Vec<_>>();
    assert_eq!(delivered_set_sizes(&lines(256)), vec![256]);
    assert_eq!(delivered_set_sizes(&lines(257)), vec![256, 1]);
}

#[test]
fn max_batch_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::MAX_BATCH_BYTES, 1_048_576);
    // A line set is counted as each line plus its newline: two lines of 524_287 bytes frame to exactly
    // 1_048_576 bytes and go together; one more byte splits them.
    let line = |n: usize| "b".repeat(n);
    assert_eq!(
        delivered_set_sizes(&[line(524_287), line(524_287)]),
        vec![2]
    );
    assert_eq!(
        delivered_set_sizes(&[line(524_287), line(524_288)]),
        vec![1, 1]
    );
    // A single line larger than the bound still goes alone.
    assert_eq!(delivered_set_sizes(&[line(1_048_577)]), vec![1]);
}

#[test]
fn default_deliver_timeout_fires_at_its_published_value() {
    assert_eq!(super::DEFAULT_DELIVER_TIMEOUT, Duration::from_secs(30));
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    // The system clock, so teardown drains; the deadline is checked against the call's own reading.
    // `timeout_ms` 0: no instance cap, so the default deadline applies.
    let door = PortDoor::prepare(
        "deadline",
        port.clone(),
        Disk::at(0).bound(),
        &InstanceLimits::default(),
        Arc::new(Observations::default()),
        clock(),
    );
    door.start().expect("starts");
    send(&door, x::STREAM_LOGS, "x");
    next(&rx);
    let (deadline, mono_ns) = port.cxs.lock().unwrap()[0];
    let after = |s: u64| {
        door.shared
            .clock
            .instant(busbar_contract::clock::Deadline::at(
                mono_ns + s * 1_000_000_000,
            ))
    };
    assert_eq!(deadline, after(30), "the deadline is exactly 30 s out");
    assert!(deadline > after(29), "29 s is before the deadline");
    assert!(deadline < after(31), "31 s is after the deadline");
    assert!(door.stop_until(Instant::now() + WAIT).clean());
}

#[test]
fn resend_cap_is_exactly_its_published_value() {
    use busbar_contract::retry::Backoff;
    assert_eq!(super::RESEND_CAP, Duration::from_secs(60));
    let backoff = Backoff::new(super::RESEND_BASE, super::RESEND_CAP);
    // 250 ms doubles per failure: failure 8 is 32 s (below the cap), failure 9 would be 64 s and is held at 60 s.
    assert_eq!(backoff.ceiling(8), Duration::from_secs(32));
    assert_eq!(backoff.ceiling(9), Duration::from_secs(60));
    assert_eq!(backoff.ceiling(u32::MAX), Duration::from_secs(60));
    assert_eq!(backoff.delay(8, 1.0), Duration::from_secs(32));
    assert_eq!(backoff.delay(9, 1.0), Duration::from_secs(60));
    // The pump's own wait never passes the cap whatever the attempt, and a Retry-After of exactly the cap is
    // honoured to the second.
    for attempt in [9, 10, 100, u32::MAX] {
        for _ in 0..32 {
            assert!(super::Shared::resend_wait(attempt, None) <= Duration::from_secs(60));
        }
        assert_eq!(
            super::Shared::resend_wait(attempt, Some(60)),
            Duration::from_secs(60)
        );
    }
}

// ---- PD-LIM2TA: one delivered line set's bounds (MAX_BATCH_LINES, MAX_BATCH_BYTES) -------------

/// A prepared (not yet pumping) door over a fresh double, so every queued line is there when the
/// first line set is cut.
fn lim_prepared() -> (Arc<PortDoor>, Receiver<Call>) {
    let (port, rx) = Double::new(&[x::STREAM_LOGS]);
    let door = PortDoor::prepare(
        "lim-batch",
        port,
        Disk::at(0).bound(),
        &InstanceLimits::default(),
        Arc::new(Observations::default()),
        clock(),
    );
    (door, rx)
}

#[test]
fn lim_max_batch_lines_at_limit_accepted() {
    let (door, rx) = lim_prepared();
    for i in 0..super::MAX_BATCH_LINES {
        send(&door, x::STREAM_LOGS, &format!("{{\"n\":{i}}}"));
    }
    door.start().expect("publication starts the pump");
    let first = next(&rx);
    assert_eq!(
        first.lines.len(),
        super::MAX_BATCH_LINES,
        "MAX_BATCH_LINES queued lines go as one line set"
    );
    assert!(door.stop_until(Instant::now() + WAIT).clean());
}

#[test]
fn lim_max_batch_lines_over_limit_refused() {
    let (door, rx) = lim_prepared();
    for i in 0..=super::MAX_BATCH_LINES {
        send(&door, x::STREAM_LOGS, &format!("{{\"n\":{i}}}"));
    }
    door.start().expect("publication starts the pump");
    let first = next(&rx);
    assert_eq!(
        first.lines.len(),
        super::MAX_BATCH_LINES,
        "a line set never holds more than MAX_BATCH_LINES lines"
    );
    let second = next(&rx);
    assert_eq!(
        second.lines,
        vec![format!("{{\"n\":{}}}", super::MAX_BATCH_LINES).into_bytes()],
        "the line over the bound goes in the next line set"
    );
    assert!(door.stop_until(Instant::now() + WAIT).clean());
}

/// Two lines whose bytes plus one newline each come to exactly `total`.
fn lim_two_lines_totalling(total: usize) -> (String, String) {
    let a = super::MAX_BATCH_BYTES / 2 - 1;
    let b = total - 2 - a;
    ("a".repeat(a), "b".repeat(b))
}

#[test]
fn lim_max_batch_bytes_at_limit_accepted() {
    let (door, rx) = lim_prepared();
    let (a, b) = lim_two_lines_totalling(super::MAX_BATCH_BYTES);
    send(&door, x::STREAM_LOGS, &a);
    send(&door, x::STREAM_LOGS, &b);
    door.start().expect("publication starts the pump");
    let first = next(&rx);
    assert_eq!(
        first.lines,
        vec![a.into_bytes(), b.into_bytes()],
        "lines of MAX_BATCH_BYTES (each with its newline) go as one line set"
    );
    assert!(door.stop_until(Instant::now() + WAIT).clean());
}

#[test]
fn lim_max_batch_bytes_over_limit_refused() {
    let (door, rx) = lim_prepared();
    let (a, b) = lim_two_lines_totalling(super::MAX_BATCH_BYTES + 1);
    send(&door, x::STREAM_LOGS, &a);
    send(&door, x::STREAM_LOGS, &b);
    door.start().expect("publication starts the pump");
    let first = next(&rx);
    assert_eq!(
        first.lines,
        vec![a.into_bytes()],
        "a line that would take the set one byte over MAX_BATCH_BYTES is not added"
    );
    let second = next(&rx);
    assert_eq!(
        second.lines,
        vec![b.into_bytes()],
        "it goes in the next line set"
    );
    assert!(door.stop_until(Instant::now() + WAIT).clean());
}
