// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kind-level export double the export conformance cases drive the kernel's export pump
//! (`busbar_plugin_loader::export_pump::PortDoor`) through: an `ExportPort` that answers from a script and reports
//! every `deliver` call, and a disk lane that records every append. No export image is loaded.

use std::collections::VecDeque;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::clock::HostClock;
use busbar_contract::export_calls::{
    Delivered as Queued, ExportCalls, ExportObservation, ExportObserver,
};
use busbar_plugin_abi::host_side::caller::{BoxFut, InstanceLimits};
use busbar_plugin_abi::kinds::export::export as x;
use busbar_plugin_loader::export_pump::{AppendBytes, AppendDenied, DestAppend, PortDoor};
use busbar_ports::export::{Custody, Delivered, ExportPort, FamilyIn, RecorderNeeds, ScopeInfo};
use busbar_ports::{CallCx, PortError};

pub const WAIT: Duration = Duration::from_secs(5);
pub const ACCEPTED: Custody = Custody {
    level: x::CUSTODY_ACCEPTED,
    recheck_s: 0,
};

/// One `deliver` call as the port received it.
pub struct Call {
    pub stream: u32,
    pub delivery: u64,
    pub attempt: u32,
    pub lines: Vec<Vec<u8>>,
}

pub struct Double {
    streams: u32,
    span: bool,
    ceiling: Option<u32>,
    scopes: Vec<ScopeInfo>,
    script: Mutex<VecDeque<Result<Delivered, PortError>>>,
    calls: Mutex<Sender<Call>>,
    seen: Mutex<Vec<String>>,
}

impl Double {
    /// A port declaring `streams`, one `/metrics` scope, `span` records and a custody `ceiling`.
    pub fn new(streams: &[u32], span: bool, ceiling: Option<u32>) -> (Arc<Self>, Receiver<Call>) {
        let (tx, rx) = channel();
        let port = Arc::new(Self {
            streams: streams.iter().fold(0, |m, s| m | (1 << s)),
            span,
            ceiling,
            scopes: vec![ScopeInfo {
                scope: x::SCOPE_METRICS,
                path: "/metrics".into(),
            }],
            script: Mutex::new(VecDeque::new()),
            calls: Mutex::new(tx),
            seen: Mutex::new(Vec::new()),
        });
        (port, rx)
    }

    /// The next `deliver` answers `answer` (default: ACK every line at ACCEPTED).
    pub fn answer(&self, answer: Result<Delivered, PortError>) {
        self.script.lock().unwrap().push_back(answer);
    }

    /// Every family name, label key and label value `render` was lent.
    pub fn rendered_words(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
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
        None
    }
    fn span_records(&self) -> bool {
        self.span
    }
    fn deliver<'a>(
        &'a self,
        _cx: CallCx,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: &'a [&'a [u8]],
    ) -> BoxFut<'a, Result<Delivered, PortError>> {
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
        Box::pin(async move { answer })
    }
    fn custody_ceiling(&self) -> Option<u32> {
        self.ceiling
    }
    fn pending_capacity(&self) -> Option<u64> {
        None
    }
    fn confirm(&self, _cx: CallCx, _delivery: u64) -> BoxFut<'_, Result<Custody, PortError>> {
        Box::pin(async {
            Err(PortError::Refused {
                code: busbar_plugin_abi::fail::refused::R_UNSUPPORTED,
                text: "the double does not declare confirm".into(),
                error: None,
            })
        })
    }
    fn render(
        &self,
        _scope: u32,
        snapshot: &[FamilyIn<'_>],
        sink: &mut dyn FnMut(&str, &[u8]),
    ) -> Result<(), PortError> {
        let mut seen = self.seen.lock().unwrap();
        for family in snapshot {
            seen.push(family.name.to_string());
            for sample in family.samples {
                for (k, v) in sample.labels {
                    seen.push(k.to_string());
                    seen.push(v.to_string());
                }
            }
        }
        sink("text/plain; version=0.0.4", b"rendered");
        Ok(())
    }
}

/// The disk lane double: records each append (a batch joined with newlines, or the plugin's own bytes).
#[derive(Default)]
pub struct Disk {
    pub appended: Mutex<Vec<(u32, Vec<u8>)>>,
    pub deny: Mutex<Option<AppendDenied>>,
}

impl DestAppend for Disk {
    fn append(&self, dest: u32, bytes: AppendBytes<'_>) -> Result<(), AppendDenied> {
        if let Some(denied) = *self.deny.lock().unwrap() {
            return Err(denied);
        }
        let bytes = match bytes {
            AppendBytes::Batch(lines) => lines.iter().fold(Vec::new(), |mut b, l| {
                b.extend_from_slice(l);
                b.push(b'\n');
                b
            }),
            AppendBytes::Owned(b) => b,
        };
        self.appended.lock().unwrap().push((dest, bytes));
        Ok(())
    }
}

struct Ignore;

impl ExportObserver for Ignore {
    fn observe(&self, _event: ExportObservation) {}
}

fn clock() -> HostClock {
    fn sleep(at: Instant) -> busbar_contract::clock::Sleep {
        Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(at)))
    }
    HostClock::system(sleep)
}

/// The pump over `port` and `disk`, started.
pub fn open(label: &str, port: Arc<Double>, disk: Arc<Disk>) -> Arc<PortDoor> {
    PortDoor::open(
        label,
        port,
        disk,
        &InstanceLimits::default(),
        Arc::new(Ignore),
        clock(),
    )
    .expect("the pump starts")
}

/// Queue one line on `stream`; the kernel accepts it.
pub fn send(door: &PortDoor, stream: u32, line: &str) {
    assert_eq!(
        door.deliver(stream as u8, line.as_bytes().to_vec(), Box::new(())),
        Queued::Queued
    );
}

pub fn next(rx: &Receiver<Call>) -> Call {
    rx.recv_timeout(WAIT).expect("the pump called deliver")
}

/// Wait until `door` counted `want` lines at `level` on `stream`.
pub fn await_custody(door: &PortDoor, stream: u32, level: u32, want: u64) {
    let deadline = Instant::now() + WAIT;
    while door.custody_total(stream, level) < want && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(door.custody_total(stream, level), want);
}
