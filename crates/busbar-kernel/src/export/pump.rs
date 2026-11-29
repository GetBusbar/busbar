// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export switch-over (WBS W2-SW-EXPORT, IF §8.5 round 33, §11.3, §12.21, §49): the kernel's export lane
//! ([`PortDoor`]) driven over one instance's MIN-3 [`ExportPort`] in place of the old export door.
//!
//! The pump here is the round-33 shape: it mints every line set's `delivery` (one process-wide counter seeded
//! once from busbar-crypto's random draw, never a clock, 0 skipped), counts `attempt` (1 on first send, +1 on a
//! resend of the same lines, and the unaccepted rest after an `ACK{accepted}` is a new line set with a fresh
//! `delivery` and `attempt` + 1), and calls `ExportPort::deliver(cx, stream, delivery, attempt, lines)`. An
//! `Append` answer goes to the instance's [`BoundDisk`] (core's disk lane, §12.21) with the delivered prefix
//! verbatim when the plugin sent no bytes. Custody is counted per (stream, level); in 1.6.0 every non-content
//! answer is at or above the required ACCEPTED, so the pump never confirms or pauses for it, and an APPEND counts
//! ACCEPTED (the disk lane does not sync). Every disk receipt also goes to the instance's disk-fault latch
//! (`export::disk_faults`): an open, append, retention, shift or rename fault is counted on each occurrence and
//! raised once per condition under the plugin's declared number (7073-7077), or uncoded when it declared none;
//! retries, drops and custody are unchanged by it. Nothing of the old `deliver(h, stream, batch)` shape, its
//! time-derived `op_id` or its `_reserved` field is read here.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

use busbar_contract::clock::{Deadline, HostClock};
use busbar_contract::export_calls::{
    Delivered as Queued, ExportCustodyLevel, ExportDropReason, ExportLossKind, ExportObservation,
    ExportObserver, Family, RecorderRequirements, Served,
};
use busbar_contract::route::Route;
use busbar_contract::secure::SecureVec;
use busbar_contract::services::{DiskDest, DiskReport, DiskRotate};
use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::caller::CallStack;
use busbar_plugin_sdk::kinds::export::export as x;

use busbar_ports::binder::ConfigBinder;
use busbar_ports::export::{Delivered, ExportPort};
use busbar_ports::{CallCx, PortError};

use crate::export::delivery::{Admit, ExportBreaker, Outcome};
use crate::host_disk::{DiskLane, RotationSink, RotationWords};

/// Lines one instance holds queued before the kernel's next line is shed (the old door's bound).
pub use busbar_contract::export_calls::MAX_QUEUED_LINES;
/// Lines in one delivered line set at most.
const MAX_BATCH_LINES: usize = 256;
/// Bytes in one delivered line set at most (a single larger line still goes alone).
const MAX_BATCH_BYTES: usize = 1024 * 1024;
/// Sends of one line set at most before its lines are dropped and counted.
pub const DELIVER_ATTEMPTS: u32 = 3;
/// The per-delivery deadline when the instance's `limits.timeout_ms` is 0 (no extra cap).
pub const DEFAULT_DELIVER_TIMEOUT: Duration = Duration::from_secs(30);
/// The Retry-After clamp of `RetrySite::ExportDeliver` (§12.3).
pub const RETRY_AFTER_CLAMP_S: u64 = 300;
/// The shared host schedule's first failure ceiling (IF §49 Q5).
pub const RESEND_BASE: Duration = Duration::from_millis(250);
/// Exponential backoff is capped independently of a backend's Retry-After hint.
const RESEND_CAP: Duration = Duration::from_secs(60);
/// A request on a mounted export route that is none of the instance's snapshot scopes: a MIN-3
/// export instance answers only its declared scopes ([`PortDoor::render_scope`]).
pub(crate) const SERVES_NO_ROUTES: &str = "a MIN-3 export instance serves no routes of its own";

/// The bytes an `Append` answer asks core to append: the delivered prefix as handed to the plugin (no copy), or
/// the plugin's own rendered bytes (IF §12.21 `AppendBytes`).
pub enum AppendBytes<'a> {
    Batch(&'a [&'a [u8]]),
    Owned(Vec<u8>),
}

/// Why an append did not land (IF §12.21 `DiskDenied`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppendDenied {
    /// `dest` names no binding of this instance: the lines are dropped and counted, never resent.
    Foreign,
    LaneFull,
    LaneGone,
    Failed(u32),
}

/// The instance's bound destinations, as core's disk lane serves them (IF §12.21 `DiskSink`): the binder's
/// `dest` lookup of exactly this instance, written through the host's one [`DiskLane`].
pub struct BoundDisk {
    instance: u64,
    binder: Arc<dyn ConfigBinder>,
    lane: Arc<DiskLane>,
}

impl BoundDisk {
    #[must_use]
    pub fn new(instance: u64, binder: Arc<dyn ConfigBinder>, lane: Arc<DiskLane>) -> Self {
        Self {
            instance,
            binder,
            lane,
        }
    }

    /// Append `bytes` to this instance's bound destination `dest` and wait for the lane's receipt.
    ///
    /// # Errors
    /// [`AppendDenied::Foreign`] when `dest` names no binding of this instance; the lane's refusal or the
    /// write's failed step otherwise.
    pub fn append(&self, dest: u32, bytes: AppendBytes<'_>) -> Result<(), AppendDenied> {
        let (report, _) = self.append_report(dest, bytes)?;
        if report.step == 0 {
            Ok(())
        } else {
            Err(AppendDenied::Failed(
                u32::try_from(report.step)
                    .unwrap_or(busbar_plugin_sdk::fail::failed::F_UNAVAILABLE),
            ))
        }
    }

    /// [`Self::append`] with the lane's whole receipt: every receipt, a failed step included, comes back with
    /// the bound destination's path, so the caller can raise the disk fault it carries.
    ///
    /// # Errors
    /// [`AppendDenied::Foreign`] when `dest` names no binding of this instance; `Failed(F_LIMIT)` when the
    /// delivered lines cannot be framed; the lane's refusal ([`AppendDenied::LaneFull`],
    /// [`AppendDenied::LaneGone`]) otherwise. A write's failed step is an `Ok` receipt.
    pub fn append_report(
        &self,
        dest: u32,
        bytes: AppendBytes<'_>,
    ) -> Result<(DiskReport, Arc<str>), AppendDenied> {
        self.append_noted(dest, bytes)
            .map(|(report, path, _)| (report, path))
    }

    /// [`Self::append_report`], also returning the OS words of any failed rotation step. Those are for the
    /// server log only: the receipt a plugin sees is unchanged.
    ///
    /// # Errors
    /// As [`Self::append_report`].
    pub fn append_noted(
        &self,
        dest: u32,
        bytes: AppendBytes<'_>,
    ) -> Result<(DiskReport, Arc<str>, RotationWords), AppendDenied> {
        let bound = self
            .binder
            .dest(self.instance, dest)
            .ok_or(AppendDenied::Foreign)?;
        // The disk lane takes its destination across to its own thread: the key and path the binding
        // made once are shared with it (two reference counts), never copied per append.
        let to = DiskDest {
            key: Arc::clone(&bound.key),
            path: Arc::clone(&bound.path),
            rotate_at: Some(bound.rotate_mb.saturating_mul(1024 * 1024)),
            rotate: DiskRotate::declared(Some(bound.keep)),
        };
        let bytes = match bytes {
            AppendBytes::Owned(bytes) => bytes,
            AppendBytes::Batch(lines) => {
                let mut bytes = SecureVec::new();
                for line in lines {
                    bytes
                        .extend(line)
                        .and_then(|()| bytes.push(b'\n'))
                        .map_err(|_| {
                            AppendDenied::Failed(busbar_plugin_sdk::fail::failed::F_LIMIT)
                        })?;
                }
                bytes.into_vec()
            }
        };
        let (send, received) = std::sync::mpsc::sync_channel(1);
        let words = RotationSink::default();
        self.lane
            .submit_noted(
                to,
                bytes,
                Box::new(move |stored| {
                    let _ = send.send(DiskReport::of(&stored));
                }),
                Some(Arc::clone(&words)),
            )
            .map_err(|report| {
                if report.error == crate::host_disk::LANE_FULL {
                    AppendDenied::LaneFull
                } else {
                    AppendDenied::LaneGone
                }
            })?;
        // The export pump is a blocking worker. An accepted append must get its real receipt;
        // abandoning it and retrying could duplicate a write still owned by the disk lane.
        // PortDoor's bounded stop reports a nonquiescent worker without closing its owners.
        let report = received.recv().map_err(|_| AppendDenied::LaneGone)?;
        let rotation = *words
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok((report, Arc::clone(&bound.path), rotation))
    }
}

/// One export instance's live binding: its port and its disk lane, always swapped together (DES-454 §4.1).
pub struct ExportBinding {
    pub port: Arc<dyn ExportPort>,
    pub disk: Arc<BoundDisk>,
}

/// Why [`PortDoor::swap_binding`] kept the binding it holds. The successor is handed back with it, so the caller
/// closes it explicitly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapRefused {
    /// The successor differs in streams, scopes, recorder needs, span records or custody ceiling.
    ShapeChanged,
    /// The door is draining or stopped.
    Stopping,
    /// The door no longer holds the binding the caller read (another swap won).
    Superseded,
}

static DELIVERY: OnceLock<AtomicU64> = OnceLock::new();

/// The next core-minted delivery id: never 0, never time-derived (§8.5 round 33).
fn mint_delivery() -> Result<u64, busbar_contract::crypto::RngError> {
    mint_delivery_with(&DELIVERY, busbar_contract::crypto::u64)
}

/// `mint_delivery` over an injected counter cell and seed source, so a test can fail the RNG.
fn mint_delivery_with(
    counter: &OnceLock<AtomicU64>,
    seed: impl FnOnce() -> Result<u64, busbar_contract::crypto::RngError>,
) -> Result<u64, busbar_contract::crypto::RngError> {
    // A failed seed leaves the cell empty, so the next call draws again and recovers once the RNG works. Two
    // racing first calls may both draw; the cell keeps one.
    let next = match counter.get() {
        Some(next) => next,
        None => {
            let drawn = seed().inspect_err(|_| {
                tracing::error!(
                    "the random number generator failed; an export delivery is refused until it recovers"
                );
            })?;
            counter.get_or_init(|| AtomicU64::new(drawn))
        }
    };
    loop {
        let id = next.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return Ok(id);
        }
    }
}

pub use crate::off_path::export_pump::stream_ids;

pub(crate) struct Line {
    stream: u8,
    pub(crate) bytes: SecureVec,
    _hold: Box<dyn Send>,
}

#[derive(Default)]
struct Lifecycle {
    deadline: Option<Instant>,
    dropped_at_start: u64,
    finished: bool,
}

/// A bounded shutdown observation. A cancelled call is never reported as a clean drain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopReport {
    pub worker_stopped: bool,
    pub queued: u64,
    pub in_flight: u64,
    pub dropped: u64,
    pub cancelled: bool,
}

impl StopReport {
    pub fn clean(self) -> bool {
        self.worker_stopped
            && self.queued == 0
            && self.in_flight == 0
            && self.dropped == 0
            && !self.cancelled
    }
}

struct Shared {
    /// DES-454 §4.1: the port and its disk lane, one cell swapped whole. The pump loads it once per attempt;
    /// every other reader once per call.
    binding: ArcSwap<ExportBinding>,
    observer: Arc<dyn ExportObserver>,
    label: Box<str>,
    timeout: Duration,
    /// The node's host clock: each delivery reads it once (its deadline and the exporter's `mono_ns`).
    clock: HostClock,
    queue: Mutex<VecDeque<Line>>,
    wake: Condvar,
    stop: AtomicBool,
    abort: AtomicBool,
    in_flight: AtomicU64,
    lifecycle: Mutex<Lifecycle>,
    settled: Condvar,
    cancellation: Mutex<Option<futures::channel::oneshot::Sender<()>>>,
    shed: AtomicU64,
    delivered: AtomicU64,
    /// `export_custody_total{instance, stream, level}`, indexed `[stream][level]`.
    custody: [[AtomicU64; 4]; x::STREAM_COUNT as usize],
    /// The instance's one breaker cell (IF §8.5 round 33, §49): asked before every send, fed every answer.
    breaker: ExportBreaker,
    /// The disk lane's faults on this instance's appends: counted each time, logged once per condition.
    disk_faults: crate::export::disk_faults::DiskFaults,
}

impl Shared {
    /// The host clock's present moment as an `Instant`: its one reading, converted, never an OS read here.
    fn now(&self) -> Instant {
        self.clock.instant(Deadline::at(self.clock.now().mono_ns))
    }

    /// The breaker's seconds: the host clock's monotonic reading, so a wall-clock step neither opens nor
    /// closes the cell (it only compares its own readings).
    fn breaker_now(&self) -> u64 {
        self.clock.now().mono_ns / 1_000_000_000
    }

    fn lifecycle(&self) -> MutexGuard<'_, Lifecycle> {
        self.lifecycle.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn expired(&self) -> bool {
        self.abort.load(Ordering::Acquire)
            || self.lifecycle().deadline.is_some_and(|d| self.now() >= d)
    }

    fn abort(&self) {
        self.abort.store(true, Ordering::Release);
        if let Some(cancel) = self
            .cancellation
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = cancel.send(());
        }
        // Pair with the queue lock so a waiter cannot miss the wake before parking.
        let _queue = self.lock();
        self.wake.notify_all();
    }

    fn wait_retry(&self, wait: Duration) {
        let until = self.now() + wait;
        let mut queue = self.lock();
        loop {
            if self.expired() {
                return;
            }
            let deadline = self.lifecycle().deadline.map_or(until, |d| d.min(until));
            let Some(left) = deadline.checked_duration_since(self.now()) else {
                return;
            };
            let (next, _) = self
                .wake
                .wait_timeout(queue, left)
                .unwrap_or_else(|p| p.into_inner());
            queue = next;
        }
    }

    fn call(
        &self,
        port: &dyn ExportPort,
        stream: u8,
        delivery: u64,
        attempt: u32,
        views: &[&[u8]],
    ) -> Option<Result<Delivered, PortError>> {
        let (send, receive) = futures::channel::oneshot::channel();
        {
            let mut slot = self.cancellation.lock().unwrap_or_else(|p| p.into_inner());
            if self.expired() {
                return None;
            }
            *slot = Some(send);
        }
        let result = futures::executor::block_on(futures::future::select(
            port.deliver(
                self.cx(delivery),
                u32::from(stream),
                delivery,
                attempt,
                views,
            ),
            receive,
        ));
        self.cancellation
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        match result {
            futures::future::Either::Left((answer, _)) => Some(answer),
            futures::future::Either::Right((_, pending)) => {
                // Dropping the proxy future cancels its chain before releasing Need/input buffers.
                // If native cancellation blocks, this worker retains Shared and its live instance.
                drop(pending);
                None
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<Line>> {
        self.queue.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Waits for the next line set: the front line's stream, up to the batch bounds. None once stopping.
    fn next_set(&self) -> Option<(u8, Vec<Line>)> {
        let mut q = self.lock();
        loop {
            if self.expired() {
                return None;
            }
            if let Some(stream) = q.front().map(|l| l.stream) {
                let (mut lines, mut bytes) = (Vec::new(), 0usize);
                while let Some(l) = q.front() {
                    let fits = lines.is_empty()
                        || (lines.len() < MAX_BATCH_LINES
                            && bytes + l.bytes.len() < MAX_BATCH_BYTES);
                    if l.stream != stream || !fits {
                        break;
                    }
                    bytes += l.bytes.len() + 1;
                    lines.extend(q.pop_front());
                }
                self.in_flight.store(lines.len() as u64, Ordering::Release);
                return Some((stream, lines));
            }
            if self.stop.load(Ordering::Acquire) {
                return None;
            }
            q = self.wake.wait(q).unwrap_or_else(|p| p.into_inner());
        }
    }

    fn drop_lines(&self, n: usize, reason: ExportDropReason) {
        if n == 0 {
            return;
        }
        self.shed.fetch_add(n as u64, Ordering::Relaxed);
        // The bound root observer owns coded, export-excluded diagnostics and durable evidence.
        // Logging here would feed this loss back into the same export queue.
        self.observer.observe(ExportObservation::Dropped {
            reason,
            lines: n as u64,
        });
    }

    fn count_custody(&self, stream: u8, level: u32, n: usize) {
        // The loader owns wire classification; the observer receives only neutral checked levels.
        let checked = match level {
            x::CUSTODY_ACCEPTED => ExportCustodyLevel::Accepted,
            x::CUSTODY_DURABLE => ExportCustodyLevel::Durable,
            x::CUSTODY_INDEXED => ExportCustodyLevel::Indexed,
            _ => return,
        };
        let Some(stream_kind) =
            busbar_contract::export_stream::ExportStream::from_id(u32::from(stream))
        else {
            return;
        };
        if n == 0 {
            return;
        }
        if let Some(cell) = self
            .custody
            .get(stream as usize)
            .and_then(|row| row.get(level as usize))
        {
            cell.fetch_add(n as u64, Ordering::Relaxed);
        }
        self.observer.observe(ExportObservation::Custody {
            stream: stream_kind,
            level: checked,
            lines: n as u64,
        });
    }

    fn cx(&self, delivery: u64) -> CallCx {
        // The host clock, read once for this delivery: the deadline is set from it and the
        // exporter is handed it.
        let at = self.clock.now();
        let timeout = self.clock.instant(Deadline::after(at, self.timeout));
        CallCx {
            deadline: self
                .lifecycle()
                .deadline
                .map_or(timeout, |d| d.min(timeout)),
            request_id: delivery,
            stack: CallStack::default(),
            mono_ns: at.mono_ns,
            ledger: busbar_ports::ledger::LedgerKey::NONE,
        }
    }

    /// The shared backoff for the preceding failed attempt, never below Retry-After or the host floor.
    fn resend_wait(attempt: u32, retry_after_s: Option<u64>) -> Duration {
        busbar_contract::retry::Backoff::new(RESEND_BASE, RESEND_CAP)
            .delay(attempt.saturating_sub(1), busbar_contract::retry::unit())
            .max(Duration::from_secs(retry_after_s.unwrap_or(0)))
            .min(Duration::from_secs(RETRY_AFTER_CLAMP_S))
    }

    /// Delivers one line set until every line is accepted, refused or out of attempts.
    fn deliver_set(&self, stream: u8, lines: &[Line]) {
        self.deliver_set_with(stream, lines, mint_delivery);
    }

    /// [`Self::deliver_set`] over an injected delivery-id source, so a test can fail the RNG.
    fn deliver_set_with(
        &self,
        stream: u8,
        lines: &[Line],
        mut mint: impl FnMut() -> Result<u64, busbar_contract::crypto::RngError>,
    ) {
        // The set's views, made once: each attempt lends the tail not yet accepted. Released with the set.
        let views = crate::off_path::export_pump::set_views(lines);
        // No random id, no offer: a fabricated id could repeat across runs and make a deduplicating receiver drop
        // real records. The lines are refused and counted; a later set retries the seed.
        let Ok(mut delivery) = mint() else {
            self.drop_lines(lines.len(), ExportDropReason::Refused);
            return;
        };
        let mut attempt = 1u32;
        let mut start = 0usize;
        while start < lines.len() {
            self.in_flight
                .store((lines.len() - start) as u64, Ordering::Release);
            if self.expired() {
                self.drop_lines(lines.len() - start, ExportDropReason::Stopped);
                return;
            }
            if attempt > DELIVER_ATTEMPTS {
                self.drop_lines(lines.len() - start, ExportDropReason::AttemptsExhausted);
                return;
            }
            // The breaker is asked before every send. While it is held open the set is not offered: it is
            // dropped and counted as AttemptsExhausted, the existing reason for lines lost to a sink that keeps
            // failing; its attempts are spent across sets (five consecutive FAILED answers opened the cell). A
            // distinct reason would be a new contract-facing variant, outside this change.
            let probe = match self.breaker.admit(self.breaker_now()) {
                Admit::Ready => None,
                Admit::Probe(epoch) => Some(epoch),
                Admit::Held { .. } => {
                    self.drop_lines(lines.len() - start, ExportDropReason::AttemptsExhausted);
                    return;
                }
            };
            let views = &views[start..];
            // Per attempt: an attempt already running on the old binding completes there; every later one
            // goes to whatever the cell holds then (DES-454 §4.3).
            let binding = self.binding.load_full();
            let answer = self.call(&*binding.port, stream, delivery, attempt, views);
            // The answer as a fact about the backend: a FAILED counts (the cell excludes F_BUSY), an ACK or
            // APPEND is a delivery, and a refusal, fault, call error or no answer is no health fact.
            let outcome = match &answer {
                Some(Ok(_)) => Outcome::Delivered,
                Some(Err(PortError::Failed {
                    code,
                    retry_after_s,
                    ..
                })) => Outcome::Failed {
                    code: *code,
                    retry_after_s: *retry_after_s,
                },
                Some(Err(_)) | None => Outcome::NotHealth,
            };
            let now = self.breaker_now();
            match probe {
                Some(epoch) => self.breaker.probe_done(epoch, now, outcome),
                None => self.breaker.record(now, outcome),
            }
            let Some(answer) = answer else {
                self.drop_lines(lines.len() - start, ExportDropReason::Stopped);
                return;
            };
            // DES-454 §4.3: a refusal or failure from a binding the door no longer holds is not final. Before any
            // backoff, the next attempt goes to the successor, and still counts against DELIVER_ATTEMPTS.
            if answer.is_err() && !Arc::ptr_eq(&self.binding.load(), &binding) {
                attempt += 1;
                continue;
            }
            let resend = |attempt: &mut u32, retry_after_s: Option<u64>| {
                *attempt += 1;
                if *attempt <= DELIVER_ATTEMPTS {
                    self.wait_retry(Self::resend_wait(*attempt, retry_after_s));
                }
            };
            match answer {
                Ok(Delivered::Acked { accepted, custody }) => {
                    let n = usize::try_from(accepted).map_or(views.len(), |a| a.min(views.len()));
                    if n == 0 {
                        resend(&mut attempt, None);
                        continue;
                    }
                    self.count_custody(stream, custody.level, n);
                    self.delivered.fetch_add(n as u64, Ordering::Relaxed);
                    start += n;
                    if start < lines.len() {
                        delivery = match mint() {
                            Ok(id) => id,
                            Err(_) => {
                                self.drop_lines(lines.len() - start, ExportDropReason::Refused);
                                return;
                            }
                        };
                        resend(&mut attempt, None);
                    }
                }
                Ok(Delivered::Append {
                    dest,
                    bytes,
                    accepted,
                }) => {
                    let n = usize::try_from(accepted).map_or(views.len(), |a| a.min(views.len()));
                    if n == 0 {
                        resend(&mut attempt, None);
                        continue;
                    }
                    let appended = match bytes {
                        Some(b) => binding.disk.append_noted(dest, AppendBytes::Owned(b)),
                        None => binding
                            .disk
                            .append_noted(dest, AppendBytes::Batch(&views[..n])),
                    };
                    match appended {
                        Ok((report, path, rotation)) => {
                            self.disk_faults.note_with(
                                &self.label,
                                &path,
                                &report,
                                &rotation,
                                |number| binding.port.declared_code(number),
                            );
                            if report.step != 0 {
                                resend(&mut attempt, None);
                                continue;
                            }
                            self.count_custody(stream, x::CUSTODY_ACCEPTED, n);
                            self.delivered.fetch_add(n as u64, Ordering::Relaxed);
                            start += n;
                            if start < lines.len() {
                                delivery = match mint() {
                                    Ok(id) => id,
                                    Err(_) => {
                                        self.drop_lines(
                                            lines.len() - start,
                                            ExportDropReason::Refused,
                                        );
                                        return;
                                    }
                                };
                                resend(&mut attempt, None);
                            }
                        }
                        Err(AppendDenied::Foreign) => {
                            self.drop_lines(views.len(), ExportDropReason::ForeignDestination);
                            return;
                        }
                        Err(_) => resend(&mut attempt, None),
                    }
                }
                Err(PortError::Failed {
                    code: busbar_plugin_sdk::fail::failed::F_LIMIT,
                    ..
                }) => {
                    self.drop_lines(views.len(), ExportDropReason::Refused);
                    return;
                }
                Err(PortError::Failed { retry_after_s, .. }) => resend(&mut attempt, retry_after_s),
                Err(PortError::Call(CallError::Deadline)) => resend(&mut attempt, None),
                Err(_) => {
                    self.drop_lines(views.len(), ExportDropReason::Refused);
                    return;
                }
            }
        }
    }

    fn discard_queue(&self) {
        let left = std::mem::take(&mut *self.lock());
        self.drop_lines(left.len(), ExportDropReason::Stopped);
        drop(left);
    }

    fn pump(self: Arc<Self>) {
        while let Some((stream, lines)) = self.next_set() {
            self.deliver_set(stream, &lines);
            self.in_flight.store(0, Ordering::Release);
        }
        self.discard_queue();
        self.lifecycle().finished = true;
        self.settled.notify_all();
    }
}

/// One export instance on the MIN-3 path, as the kernel's export lane drives it.
pub struct PortDoor {
    shared: Arc<Shared>,
    flows: Vec<u8>,
    routes: Vec<Route>,
    public_routes: Vec<String>,
    pump: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for PortDoor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortDoor")
            .field("instance", &self.shared.label)
            .field("flows", &self.flows)
            .finish_non_exhaustive()
    }
}

/// What a candidate's door owns of its own, built once when the candidate is prepared
/// (`off_path::export_pump`): its label, its per-delivery deadline, the streams its mask names and
/// the routes its scopes mount.
pub(crate) struct DoorParts {
    pub(crate) label: Box<str>,
    pub(crate) timeout: Duration,
    pub(crate) flows: Vec<u8>,
    pub(crate) routes: Vec<Route>,
    pub(crate) public_routes: Vec<String>,
}

impl PortDoor {
    /// Close intake and drain accepted work. Repeated calls may shorten, never extend, the deadline.
    pub fn begin_drain(&self, deadline: Instant) {
        {
            let mut life = self.shared.lifecycle();
            if let Some(prior) = life.deadline {
                life.deadline = Some(prior.min(deadline));
            } else {
                life.deadline = Some(deadline);
                life.dropped_at_start = self.dropped();
            }
        }
        let _queue = self.shared.lock();
        self.shared.stop.store(true, Ordering::Release);
        self.shared.wake.notify_all();
        self.shared.settled.notify_all();
    }

    /// Wait only within the drain budget. Call on a blocking lifecycle thread, never a runtime worker.
    /// If native code cannot return, its worker retains the port and buffers; root must report incomplete
    /// shutdown and must not close the instance or native audit owner as though that worker quiesced.
    pub fn stop_until(&self, deadline: Instant) -> StopReport {
        self.begin_drain(deadline);
        let mut life = self.shared.lifecycle();
        while !life.finished {
            let until = life.deadline.unwrap_or(deadline);
            let Some(left) = until.checked_duration_since(self.shared.now()) else {
                break;
            };
            let (next, _) = self
                .shared
                .settled
                .wait_timeout(life, left)
                .unwrap_or_else(|p| p.into_inner());
            life = next;
        }
        let finished = life.finished;
        let baseline = life.dropped_at_start;
        drop(life);
        if !finished {
            self.shared.abort();
        }
        let queued = self.shared.lock().len() as u64;
        let report = StopReport {
            worker_stopped: self.shared.lifecycle().finished,
            queued,
            in_flight: self.shared.in_flight.load(Ordering::Acquire),
            dropped: self.dropped().saturating_sub(baseline),
            cancelled: self.shared.abort.load(Ordering::Acquire),
        };
        if report.worker_stopped {
            let mut worker = self.pump.lock().unwrap_or_else(|p| p.into_inner());
            if worker
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished)
            {
                if let Some(worker) = worker.take() {
                    let _ = worker.join();
                }
            }
        }
        report
    }

    /// Assemble a candidate's door from the parts [`PortDoor::prepare`] built for it off the request
    /// path, without starting its pump.
    pub(crate) fn assemble(
        parts: DoorParts,
        port: Arc<dyn ExportPort>,
        disk: Arc<BoundDisk>,
        observer: Arc<dyn ExportObserver>,
        clock: HostClock,
    ) -> Arc<Self> {
        let DoorParts {
            label,
            timeout,
            flows,
            routes,
            public_routes,
        } = parts;
        let shared = Arc::new(Shared {
            binding: ArcSwap::from_pointee(ExportBinding { port, disk }),
            observer,
            label,
            timeout,
            clock,
            queue: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
            stop: AtomicBool::new(false),
            abort: AtomicBool::new(false),
            in_flight: AtomicU64::new(0),
            lifecycle: Mutex::new(Lifecycle {
                finished: true,
                ..Lifecycle::default()
            }),
            settled: Condvar::new(),
            cancellation: Mutex::new(None),
            shed: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            custody: Default::default(),
            breaker: ExportBreaker::new(),
            disk_faults: Default::default(),
        });
        Arc::new(Self {
            shared,
            flows,
            routes,
            public_routes,
            pump: Mutex::new(None),
        })
    }

    /// Start a prepared candidate once, after root's fallible serving assembly succeeds.
    pub fn start(&self) -> Result<(), String> {
        let mut pump = self.pump.lock().unwrap_or_else(|p| p.into_inner());
        let mut life = self.shared.lifecycle();
        if pump.is_some() || self.shared.stop.load(Ordering::Acquire) {
            return Err(crate::cold::export_pump::already_started(
                &self.shared.label,
            ));
        }
        life.finished = false;
        let shared = Arc::clone(&self.shared);
        match std::thread::Builder::new()
            .name(crate::cold::export_pump::thread_name(&shared.label))
            .spawn(move || shared.pump())
        {
            Ok(worker) => {
                *pump = Some(worker);
                Ok(())
            }
            Err(error) => {
                life.finished = true;
                Err(crate::cold::export_pump::start_failed(
                    &self.shared.label,
                    &error,
                ))
            }
        }
    }

    /// The binding in service now.
    #[must_use]
    pub fn binding(&self) -> Arc<ExportBinding> {
        self.shared.binding.load_full()
    }

    /// DES-454 §4.2 step 6, the export swap seam (core #454; reload reuses it, #461): replace `expected` with
    /// `next` when `next` matches the served shape exactly, the door is not stopping, and the door still holds
    /// `expected`. Queued lines and the delivery and attempt of a set in flight carry over; the attempt already
    /// running finishes on `expected`. Ok: the predecessor, which the caller drops off the pump thread once the
    /// pump has released it (`Arc::strong_count == 1`, §4.4). Err: `next` comes back for the caller to close.
    pub fn swap_binding(
        &self,
        expected: &Arc<ExportBinding>,
        next: ExportBinding,
    ) -> Result<Arc<ExportBinding>, (SwapRefused, ExportBinding)> {
        // Under the queue lock: `begin_drain` sets `stop` under it, and swaps serialise on it.
        let _queue = self.shared.lock();
        if self.shared.stop.load(Ordering::Acquire) || self.shared.expired() {
            return Err((SwapRefused::Stopping, next));
        }
        if !Arc::ptr_eq(&self.shared.binding.load(), expected) {
            return Err((SwapRefused::Superseded, next));
        }
        if !same_shape(&*expected.port, &*next.port) {
            return Err((SwapRefused::ShapeChanged, next));
        }
        Ok(self.shared.binding.swap(Arc::new(next)))
    }

    /// The custody ceiling the instance stated in its `open` answer (§8.5), read through L7.
    #[must_use]
    pub fn custody_ceiling(&self) -> Option<u32> {
        self.shared.binding.load().port.custody_ceiling()
    }

    /// `export_custody_total{instance, stream, level}`.
    #[must_use]
    pub fn custody_total(&self, stream: u32, level: u32) -> u64 {
        self.shared
            .custody
            .get(stream as usize)
            .and_then(|row| row.get(level as usize))
            .map_or(0, |c| c.load(Ordering::Relaxed))
    }

    /// Lines accepted by the sink so far.
    #[must_use]
    pub fn delivered(&self) -> u64 {
        self.shared.delivered.load(Ordering::Relaxed)
    }

    /// Lines shed or dropped so far (queue full, refused, out of attempts, foreign destination, stop).
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.shared.shed.load(Ordering::Relaxed)
    }
}

impl Drop for PortDoor {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.abort();
        let pump = self.pump.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(pump) = pump {
            if pump.is_finished() && pump.thread().id() != std::thread::current().id() {
                let _ = pump.join();
            }
            // A still-running worker owns Shared, including the live port and its buffers. Detaching
            // here is deliberate: Drop is not a shutdown protocol and must never wait without a bound.
        } else {
            // A rolled-back prepared candidate has no worker to account its retained lines.
            self.shared.discard_queue();
        }
    }
}

/// One export instance's calls, as the kernel makes them: the instance's own lane over its port.
impl PortDoor {
    /// The validated immutable recorder requirements the port declared, absent for one needing no recorder.
    #[must_use]
    pub fn recorder_requirements(&self) -> Option<RecorderRequirements> {
        self.shared
            .binding
            .load()
            .port
            .recorder()
            .map(|r| RecorderRequirements {
                retention_seconds: r.retention_s,
                key_gauge_limit: usize::try_from(r.key_gauge_limit).unwrap_or(usize::MAX),
            })
    }

    /// The streams this instance carries (its D_STREAMS mask), ascending.
    #[must_use]
    pub fn streams(&self) -> &[u8] {
        &self.flows
    }

    /// Core mounts these immutable D_SCOPE paths and supplies each scope's snapshot.
    #[must_use]
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The scope paths, granted only to the admitted recorder consumer.
    #[must_use]
    pub fn public_routes(&self) -> &[String] {
        &self.public_routes
    }

    /// The snapshot scope served at this exact declared path, if any.
    #[must_use]
    pub fn scope(&self, path: &str) -> Option<u32> {
        self.shared
            .binding
            .load()
            .port
            .scopes()
            .iter()
            .find(|scope| scope.path.as_ref() == path)
            .map(|scope| scope.scope)
    }

    /// Render a declared snapshot scope from `families`, collected by the owning kernel.
    ///
    /// # Errors
    /// The instance did not declare `scope`, or the port refused or failed the render.
    pub fn render_scope(&self, scope: u32, families: &[Family]) -> Result<Served, String> {
        // One load serves both the check and the render.
        let binding = self.shared.binding.load_full();
        if !binding
            .port
            .scopes()
            .iter()
            .any(|declared| declared.scope == scope)
        {
            return Err("the export instance did not declare this snapshot scope".into());
        }
        let mut response = Served {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
        };
        crate::off_path::export_pump::with_snapshot(families, |snapshot| {
            binding
                .port
                .render(scope, snapshot, &mut |content_type, bytes| {
                    // The response's one header, written into its own list: the last render's.
                    response.headers.clear();
                    response
                        .headers
                        .push(("content-type".into(), content_type.into()));
                    response.body.extend_from_slice(bytes);
                })
        })
        .map_err(|error| crate::cold::export_pump::render_failed(&self.shared.label, &error))?;
        Ok(response)
    }

    /// Hand one already-projected JSON line for `stream` to the instance's queue, off the request path;
    /// `hold` is released when the line leaves the queue. A shed line was already reported here once.
    pub fn deliver(&self, stream: u8, line: Vec<u8>, hold: Box<dyn Send>) -> Queued {
        if !self.flows.contains(&stream) {
            self.shed(ExportLossKind::CaptureRefused);
            return Queued::Shed;
        }
        {
            let mut q = self.shared.lock();
            if self.shared.stop.load(Ordering::Acquire) {
                drop(q);
                self.shared.drop_lines(1, ExportDropReason::Stopped);
                return Queued::Shed;
            }
            if q.len() >= MAX_QUEUED_LINES {
                drop(q);
                self.shared.drop_lines(1, ExportDropReason::QueueFull);
                return Queued::Shed;
            }
            q.push_back(Line {
                stream,
                bytes: SecureVec::from(line),
                _hold: hold,
            });
        }
        self.shared.wake.notify_one();
        Queued::Queued
    }

    /// Whether this instance takes each `traces` line's full span record as its reserved `span` field.
    #[must_use]
    pub fn takes_span_records(&self) -> bool {
        self.shared.binding.load().port.span_records()
    }

    /// Render `families` as this instance's exposition text at its metrics scope.
    ///
    /// # Errors
    /// The port refused or failed the render.
    pub fn scrape(&self, families: &[Family]) -> Result<Vec<u8>, String> {
        let binding = self.shared.binding.load_full();
        crate::off_path::export_pump::render(
            &*binding.port,
            x::SCOPE_METRICS,
            families,
            &self.shared.label,
        )
    }

    /// Report one host-side capture refusal or integrity failure with its exact classification.
    /// The door owns its own terminal drops; callers never recount a [`Queued::Shed`].
    pub fn shed(&self, kind: ExportLossKind) {
        match kind {
            ExportLossKind::Dropped(reason) => self.shared.drop_lines(1, reason),
            ExportLossKind::CaptureRefused => self
                .shared
                .observer
                .observe(ExportObservation::CaptureRefused),
            ExportLossKind::IntegrityFailed => self
                .shared
                .observer
                .observe(ExportObservation::IntegrityFailed),
        }
    }
}

/// DES-454 §4.2 step 5: a successor serves in place of its predecessor only with the same streams, scopes,
/// recorder needs, span records and custody ceiling, because the door's routes and streams stay as they are.
fn same_shape(served: &dyn ExportPort, next: &dyn ExportPort) -> bool {
    let recorder = |port: &dyn ExportPort| {
        port.recorder()
            .map(|needs| (needs.retention_s, needs.key_gauge_limit))
    };
    served.streams() == next.streams()
        && served.span_records() == next.span_records()
        && served.custody_ceiling() == next.custody_ceiling()
        && recorder(served) == recorder(next)
        && served.scopes().len() == next.scopes().len()
        && served
            .scopes()
            .iter()
            .zip(next.scopes())
            .all(|(a, b)| a.scope == b.scope && a.path == b.path)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/pump_tests.rs"]
mod tests;
