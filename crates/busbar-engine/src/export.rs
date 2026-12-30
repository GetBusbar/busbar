// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Export hub: pull `/metrics` scopes, `STREAM_AUDIT` acknowledged shipping, bounded telemetry fan-out,
//! and the rotating host disk lane (`AppendRec`).

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use busbar_config::{ExportConfig, ExportDest, Settled};
use busbar_host::egress::Accept;
use busbar_host::errors::Refusal;
use busbar_host::kinds::{AuditDeliverOut, DeliverOut, Export, ExportMeta};
use busbar_host::needs::Opening;
use busbar_host::Image;
use busbar_plugin_sdk::export as x;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::host_side::codec::export as xcodec;
use busbar_plugin_sdk::json;
use tokio::sync::mpsc::{self, error::TrySendError, Receiver, Sender};
use tokio::sync::watch;
use tokio::time::Instant;

const EXPORT_INVALID: u16 = 3131;
const STREAM_QUEUE_CAP: usize = 4096;
const STREAM_QUEUE_MAX_BYTES: usize = 16 * 1024 * 1024;
const AUDIT_QUEUE_CAP: usize = 8192;
const BATCH_MAX_LINES: usize = 256;
const BATCH_MAX_BYTES: usize = 224 * 1024;
const DELIVER_ATTEMPTS: u32 = 3;

/// Rendered pull-scope payload `(content_type, body)` or error string.
pub type RenderedScope = Result<(Box<str>, Vec<u8>), String>;

/// One committed audit chain line forwarded to `STREAM_AUDIT` exporters.
#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub node: [u8; 16],
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
    pub line: Arc<str>,
}

/// Bounded exporter channel sink that counts and logs export loss episodes.
#[derive(Debug)]
pub struct Sink<T> {
    instance: Box<str>,
    tx: Sender<T>,
    dropping: AtomicBool,
    bytes: Option<(Arc<AtomicUsize>, usize)>,
}

pub type AuditSink = Sink<AuditEvent>;

impl<T> Sink<T> {
    pub fn new(instance: impl Into<Box<str>>, tx: Sender<T>) -> Self {
        Self {
            instance: instance.into(),
            tx,
            dropping: AtomicBool::new(false),
            bytes: None,
        }
    }

    impl_one! {
        pub(crate) fn with_byte_cap(mut self, held: Arc<AtomicUsize>, max_bytes: usize) -> Self { self.bytes = Some((held, max_bytes)); self }
        pub fn send(&self, item: T) { match self.tx.try_send(item) { Ok(()) => self.dropping.store(false, Ordering::Relaxed), Err(e) => { let reason = if matches!(e, TrySendError::Full(_)) { "queue_full" } else { "stopped" }; record_drop(&self.instance, reason, 1, Some(&self.dropping)); } } }
        pub(crate) fn send_sized(&self, item: T, len: usize) { if let Some((held, max_bytes)) = &self.bytes { let admitted = held.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| { let next = cur.checked_add(len)?; (next <= *max_bytes).then_some(next) }).is_ok(); if !admitted { record_drop(&self.instance, "queue_full", 1, Some(&self.dropping)); return; } } match self.tx.try_send(item) { Ok(()) => self.dropping.store(false, Ordering::Relaxed), Err(e) => { if let Some((held, _)) = &self.bytes { held.fetch_sub(len, Ordering::AcqRel); } let reason = if matches!(e, TrySendError::Full(_)) { "queue_full" } else { "stopped" }; record_drop(&self.instance, reason, 1, Some(&self.dropping)); } } }
    }
}

fn record_drop(instance: &str, reason: &str, count: u64, episode: Option<&AtomicBool>) {
    let labels = [("instance", instance), ("reason", reason)];
    crate::metrics::count("busbar_export_dropped_total", &labels, count);
    if episode.is_some_and(|flag| !flag.swap(true, Ordering::Relaxed)) {
        crate::pipeline::warn(&format!(
            "export '{instance}': dropping export lines ({reason})"
        ));
    }
}

impl_one! {
    fn find_dest(dest: u32, destinations: &[ExportDest]) -> Option<&ExportDest> { destinations.get(usize::try_from(dest).ok()?.checked_sub(1)?) }
    fn continues((buf, _): &AuditBuf, ev: &AuditEvent) -> bool { buf.last().is_none_or(|l| l.seq.checked_add(1) == Some(ev.seq)) }
    fn export_err(name: &str, text: &str) -> Refusal { Refusal::new(EXPORT_INVALID, format!("export.{name}: {text}")) }
    fn dup_scope(name: &str, path: &str) -> Refusal { let msg = format!("duplicate scrape path `{path}` already mounted"); export_err(name, &msg) }
    /// `audit.to` names a configured instance: a misspelled one would ship no audit line and say nothing.
    fn check_audit_to(exports: &[ExportConfig], to: Option<&str>) -> Result<(), Refusal> { match to { Some(to) if !exports.iter().any(|e| e.name == to) => Err(export_err(to, "named by `audit.to`, but no such export instance is configured")), _ => Ok(()) } }
}

impl_one! {
    fn ignore_not_found(res: std::io::Result<()>) -> std::io::Result<()> { match res { Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()), other => other } }
    fn find_export_image<'a>(images: &'a [Image], module: &str) -> Option<&'a Image> { images.iter().find(|i| i.kind == KindCode::Export && i.answers_to(module)) }
    fn installed_list(images: &[Image]) -> String { let names: Vec<&str> = images.iter().filter(|i| i.kind == KindCode::Export).map(|i| i.alias.as_ref()).collect(); if names.is_empty() { "none".into() } else { names.join(", ") } }
    fn rotate_dest(dest: &ExportDest) -> std::io::Result<()> { let keep = dest.keep_files.max(1); let base = dest.path.to_string_lossy(); ignore_not_found(std::fs::remove_file(format!("{base}.{keep}")))?; for idx in (1..keep).rev() { ignore_not_found(std::fs::rename(format!("{base}.{idx}"), format!("{base}.{}", idx + 1)))?; } std::fs::rename(&dest.path, format!("{base}.1")) }
}

type StreamSenders = Vec<(u32, Sink<Vec<u8>>, Option<Vec<String>>, u32)>;
impl_one! {
    /// Filters a `STREAM_LOGS` JSON record to the sink's `fields:` allowlist or its subscribed stream classes.
    fn filter_log_line(line: &[u8], fields: Option<&[String]>, streams_mask: u32) -> Vec<u8> { let Ok(mut val) = busbar_plugin_sdk::json::parse_value(line) else { return line.to_vec(); }; let Some(obj) = val.as_object_mut() else { return line.to_vec(); }; if let Some(allow) = fields { obj.retain(|k, _| allow.iter().any(|a| a == k)); } else { if streams_mask & (1u32 << x::STREAM_IDENTITY) == 0 { for k in ["key", "group", "minted_via", "delegate", "user"] { obj.remove(k); } }; if streams_mask & (1u32 << x::STREAM_COSTS) == 0 { for k in ["spend_micros", "rate_card_version", "priced_by", "priced"] { obj.remove(k); } } } busbar_plugin_sdk::json::to_string(&val).map_or_else(|_| line.to_vec(), String::into_bytes) }
}
type TraceSenders = Vec<(Sink<Vec<u8>>, bool)>;
type LabelGroup<'a> = Vec<(&'a str, &'a str)>;

/// Process-level hub owning all opened `KindCode::Export` plugins and background shippers.
pub struct ExportHub {
    pull_scopes: HashMap<Box<str>, (Arc<Export>, u32)>,
    audit_tx: Mutex<Option<Arc<AuditSink>>>,
    audit_replay: Arc<OnceLock<AuditReplay>>,
    stream_txs: Mutex<StreamSenders>,
    trace_txs: Mutex<TraceSenders>,
    has_logs: AtomicBool,
    has_traces: AtomicBool,
    shutdown: watch::Sender<bool>,
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for ExportHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportHub")
            .field("pull_scopes", &self.pull_scopes.len())
            .finish()
    }
}

/// Platform `O_NOFOLLOW` open flag (`0x8000` / `0o100000` on Linux arm/aarch64; `0x10000` is
/// `O_DIRECT`, which rejects unaligned appends with `EINVAL` and skips symlink refusal).
#[cfg_attr(not(unix), allow(dead_code))]
const fn o_nofollow_flag(os: &str, arch: &str) -> i32 {
    match (os.as_bytes(), arch.as_bytes()) {
        (b"macos" | b"freebsd" | b"openbsd" | b"netbsd" | b"dragonfly", _) => 0x0100,
        (b"linux", b"aarch64" | b"arm") => 0x8000,
        (b"linux", _) => 0x20000,
        _ => 0,
    }
}

#[cfg(unix)]
const O_NOFOLLOW_FLAG: i32 = o_nofollow_flag(std::env::consts::OS, std::env::consts::ARCH);

impl_one! {
    /// How every export log is opened: append, and on unix owner-only and never through a symlink at the path itself.
    fn log_file_options() -> OpenOptions { let mut opts = OpenOptions::new(); opts.create(true).append(true); #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt as _; opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG); } opts }
    fn open_log_file(path: &std::path::Path) -> std::io::Result<std::fs::File> { if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) { return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "refusing to follow symlink at export log path")); } log_file_options().open(path) }
    /// Appends `bytes` whole or not at all: a failed write leaves the file as it was, so a retry repeats no line.
    fn append_to_dest(dest: &ExportDest, bytes: &[u8], durable: bool) -> std::io::Result<()> { static APPEND: Mutex<()> = Mutex::new(()); let _held = lock(&APPEND); if let Some(p) = dest.path.parent().filter(|p| !p.as_os_str().is_empty()) { std::fs::create_dir_all(p)?; } let mut file = open_log_file(&dest.path)?; let start = file.metadata()?.len(); let end: &[u8] = if bytes.ends_with(b"\n") { b"" } else { b"\n" }; let mut done = file.write_all(bytes).and_then(|()| file.write_all(end)); if durable && done.is_ok() { done = file.sync_all(); }; if done.is_err() { let _ = file.set_len(start); return done; } let max_bytes = dest.rotate_mb.saturating_mul(1024 * 1024); if max_bytes > 0 && file.metadata().is_ok_and(|m| m.len() >= max_bytes) { drop(file); if let Err(e) = rotate_dest(dest) { let labels = [("instance", "disk"), ("fault", "rename")]; crate::metrics::count("busbar_export_disk_faults_total", &labels, 1); busbar_host::say!(2, "busbar: export disk rotation failed for '{}': {e}", dest.path.display()); } } Ok(()) }
}

fn bind_dest_paths(
    settings_json: &str,
    dest_paths: &[Box<str>],
    destinations: &[ExportDest],
) -> Result<String, String> {
    if dest_paths.is_empty() {
        return Ok(settings_json.to_owned());
    }
    if destinations.is_empty() {
        return Err("missing destination `path` for file-sink exporter".to_owned());
    }
    let mut doc = json::parse_value(settings_json.as_bytes())
        .map_err(|e| format!("invalid exporter settings JSON: {e}"))?;
    for (idx, ptr) in dest_paths.iter().enumerate() {
        let handle =
            u32::try_from(idx + 1).map_err(|_| "too many export destinations".to_owned())?;
        let token = json::json!({ "$dest": handle });
        if ptr.is_empty() {
            doc = token;
            continue;
        }
        let segs: Vec<&str> = ptr
            .trim_start_matches('/')
            .split(['/', '.'])
            .filter(|s| !s.is_empty())
            .collect();
        if let Some((last, prefix)) = segs.split_last() {
            let slot = prefix
                .iter()
                .try_fold(&mut doc, |c, s| c.as_object_mut()?.get_mut(*s))
                .and_then(|c| c.as_object_mut()?.get_mut(*last));
            if let Some(slot) = slot {
                *slot = token;
            }
        }
    }
    json::to_string(&doc).map_err(|e| format!("cannot encode exporter settings: {e}"))
}

fn join_ndjson(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(lines.iter().map(|l| l.len() + 1).sum());
    for l in lines {
        out.extend_from_slice(l);
        if !l.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    out
}

pub(crate) fn spawn_rt<F: std::future::Future<Output = ()> + Send + 'static>(
    name: String,
    fut: F,
) -> Result<std::thread::JoinHandle<()>, String> {
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let thread_name = name.clone();
    let handle = std::thread::Builder::new()
        .name(name.clone())
        .spawn(move || match busbar_host::rt::current_thread() {
            Ok(rt) => {
                let _ = ready_tx.send(Ok(()));
                rt.block_on(fut);
            }
            Err(e) => {
                let _ = ready_tx.send(Err(format!(
                    "worker '{thread_name}' runtime init failed: {e}"
                )));
            }
        })
        .map_err(|e| format!("worker '{name}' spawn failed: {e}"))?;
    match ready_rx.recv() {
        Ok(Ok(())) => Ok(handle),
        res => {
            let _ = handle.join();
            Err(res
                .ok()
                .and_then(Result::err)
                .unwrap_or_else(|| format!("worker '{name}' exited during runtime init")))
        }
    }
}

async fn recv_or_tick<T>(
    rx: &mut Receiver<T>,
    shutdown: &mut watch::Receiver<bool>,
    due: Option<Instant>,
) -> Option<Option<T>> {
    if *shutdown.borrow() {
        return Some(rx.try_recv().ok());
    }
    match due {
        None => Some(tokio::select! {
            biased;
            v = rx.recv() => v,
            _ = shutdown.changed() => rx.try_recv().ok(),
        }),
        Some(at) => tokio::select! {
            biased;
            v = rx.recv() => Some(v),
            _ = shutdown.changed() => Some(rx.try_recv().ok()),
            () = tokio::time::sleep_until(at) => None,
        },
    }
}

impl_one! {
    fn next_delivery_id() -> u64 { static NEXT_DELIVERY: OnceLock<AtomicU64> = OnceLock::new(); let counter = NEXT_DELIVERY.get_or_init(|| { let raw = busbar_crypto::random::<8>().map(u64::from_le_bytes).unwrap_or_else(|_| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_nanos() as u64)); let seed = (raw & 0x7fff_ffff_ffff_ffff).max(1); AtomicU64::new(seed) }); counter.fetch_add(1, Ordering::Relaxed) }
    fn spawn_stream_worker(export: Arc<Export>, stream: u32, destinations: Vec<ExportDest>, queued_bytes: Arc<AtomicUsize>, mut rx: Receiver<Vec<u8>>, mut shutdown: watch::Receiver<bool>) -> Result<std::thread::JoinHandle<()>, String> { spawn_rt(format!("busbar-export-{stream}"), async move { let mut batch = Vec::with_capacity(BATCH_MAX_LINES); let mut batch_bytes = 0usize; let mut due: Option<Instant> = None; let tick = Duration::from_millis(200); loop { due = (!batch.is_empty()).then(|| due.unwrap_or_else(|| Instant::now() + tick)); let Some(item) = recv_or_tick(&mut rx, &mut shutdown, due).await else { flush_stream_batch(&export, stream, &destinations, &mut batch, &mut batch_bytes).await; due = None; continue; }; let Some(line) = item else { if !batch.is_empty() { flush_stream_batch(&export, stream, &destinations, &mut batch, &mut batch_bytes).await; } break; }; queued_bytes.fetch_sub(line.len(), Ordering::AcqRel); let line_framed = line.len().saturating_add(16); if !batch.is_empty() && batch_bytes.saturating_add(line_framed) > BATCH_MAX_BYTES { flush_stream_batch(&export, stream, &destinations, &mut batch, &mut batch_bytes).await; due = None; } batch_bytes = batch_bytes.saturating_add(line_framed); batch.push(line); while batch.len() < BATCH_MAX_LINES && batch_bytes < BATCH_MAX_BYTES { let Ok(more) = rx.try_recv() else { break }; queued_bytes.fetch_sub(more.len(), Ordering::AcqRel); let more_framed = more.len().saturating_add(16); if !batch.is_empty() && batch_bytes.saturating_add(more_framed) > BATCH_MAX_BYTES { flush_stream_batch(&export, stream, &destinations, &mut batch, &mut batch_bytes).await; due = None; } batch_bytes = batch_bytes.saturating_add(more_framed); batch.push(more); } if batch.len() >= BATCH_MAX_LINES || batch_bytes >= BATCH_MAX_BYTES || *shutdown.borrow() { flush_stream_batch(&export, stream, &destinations, &mut batch, &mut batch_bytes).await; due = None; } } }) }
    async fn flush_stream_batch(export: &Export, stream: u32, destinations: &[ExportDest], batch: &mut Vec<Vec<u8>>, batch_bytes: &mut usize) { let mut offset = 0usize; let mut delivery = next_delivery_id(); let mut attempt = 1u32; while offset < batch.len() { let remaining = &batch[offset..]; let refs: Vec<&[u8]> = remaining.iter().map(Vec::as_slice).collect(); let count = u64::try_from(remaining.len()).unwrap_or(u64::MAX); match export.deliver(stream, delivery, attempt, &refs).await { Ok(DeliverOut::Append { dest, payload, accepted }) => match find_dest(dest, destinations) { Some(target) => { let written = if payload.is_some() { accepted.min(count) } else { count }; let bytes = payload.unwrap_or_else(|| join_ndjson(remaining)); if let Err(e) = append_to_dest(target, &bytes, false) { if attempt < DELIVER_ATTEMPTS { let delay = Duration::from_millis(250u64 << (attempt - 1)); tokio::time::sleep(delay).await; attempt += 1; continue; } record_drop(export.name(), "attempts_exhausted", count, None); busbar_host::say!(2, "busbar: export '{}' disk append failed after {attempt} attempts: {e}", export.name()); break; }; if written < count { let adv = usize::try_from(written).unwrap_or(remaining.len()); offset = offset.saturating_add(adv); if adv > 0 && attempt < DELIVER_ATTEMPTS { delivery = next_delivery_id(); attempt += 1; continue; } let dropped = count - written; record_drop(export.name(), "refused", dropped, None); busbar_host::say!(2, "busbar: export '{}' stream {stream} partially accepted {written}/{count} lines; dropped {dropped}", export.name()); } break; } None => { record_drop(export.name(), "refused", count, None); busbar_host::say!(2, "busbar: export '{}' stream {stream} referenced unknown dest {dest}", export.name()); break; } }, Ok(DeliverOut::Ack { accepted, .. }) if accepted < count => { let adv = usize::try_from(accepted).unwrap_or(remaining.len()); offset = offset.saturating_add(adv); if attempt < DELIVER_ATTEMPTS { let delay = Duration::from_millis(250u64 << (attempt - 1)); tokio::time::sleep(delay).await; if adv > 0 { delivery = next_delivery_id(); } attempt += 1; continue; } let dropped = count - accepted; record_drop(export.name(), "refused", dropped, None); busbar_host::say!(2, "busbar: export '{}' stream {stream} partially accepted {accepted}/{count} lines; dropped {dropped}", export.name()); break; } Ok(DeliverOut::Ack { .. }) => break, Err(why) => { let permanent = why.refused || (why.limit && why.retry_after_s.is_none()); if !permanent && attempt < DELIVER_ATTEMPTS { let delay = why.retry_after_s.map(|s| Duration::from_secs(s.min(30))).unwrap_or_else(|| Duration::from_millis(250u64 << (attempt - 1))); tokio::time::sleep(delay).await; attempt += 1; continue; } let reason = if why.refused || why.limit { "refused" } else { "attempts_exhausted" }; record_drop(export.name(), reason, count, None); busbar_host::say!(2, "busbar: export '{}' stream {stream} deliver failed (attempt {attempt}, reason={reason}): {why}", export.name()); break; } } } batch.clear(); *batch_bytes = 0; }
}

/// Callback reading a retained audit chain line by sequence for gap replay ([`ExportHub::replay_audit`]).
pub type AuditReplay = Box<dyn Fn(u64) -> Option<AuditEvent> + Send + Sync>;

struct AuditLane {
    export: Arc<Export>,
    dests: Vec<ExportDest>,
    replay: Arc<OnceLock<AuditReplay>>,
    bounds: (usize, usize),
}

type AuditBuf = (Vec<AuditEvent>, usize);

fn spawn_audit_worker(
    lane: AuditLane,
    mut rx: Receiver<AuditEvent>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<std::thread::JoinHandle<()>, String> {
    spawn_rt("busbar-export-audit".into(), async move {
        let (max_lines, max_bytes) = lane.bounds;
        let mut buf: AuditBuf = (Vec::with_capacity(max_lines.min(256)), 0);
        let mut due: Option<Instant> = None;
        let tick = Duration::from_millis(250);
        loop {
            due = (!buf.0.is_empty()).then(|| due.unwrap_or_else(|| Instant::now() + tick));
            let Some(next) = recv_or_tick(&mut rx, &mut shutdown, due).await else {
                ship_audit(&lane, &mut buf, &mut shutdown).await;
                continue;
            };
            let Some(ev) = next else {
                ship_audit(&lane, &mut buf, &mut shutdown).await;
                break;
            };
            let ev_len = ev.line.len();
            // A batch is one contiguous run: a position the queue lost ends it, and the next one starts at `ev`.
            let broken = !continues(&buf, &ev);
            if !buf.0.is_empty()
                && (broken || buf.0.len() >= max_lines || buf.1.saturating_add(ev_len) > max_bytes)
            {
                ship_audit(&lane, &mut buf, &mut shutdown).await;
                due = None;
            }
            if ev_len > max_bytes {
                busbar_host::say!(2, "busbar: export '{}' audit line ({ev_len} bytes) exceeds exporter max_bytes ({max_bytes}); shipping solo", lane.export.name());
            }
            buf.1 = buf.1.saturating_add(ev_len);
            buf.0.push(ev);
            if buf.0.len() >= max_lines || buf.1 >= max_bytes {
                ship_audit(&lane, &mut buf, &mut shutdown).await;
            }
        }
    })
}

fn gap_fill(
    read: Option<&AuditReplay>,
    (lines, bytes): (usize, usize),
    held: u64,
    first: u64,
) -> AuditBuf {
    let mut fill: AuditBuf = (Vec::new(), 0);
    for seq in held.saturating_add(1)..first {
        let Some(ev) = read.and_then(|read| read(seq)) else {
            break;
        };
        let len = ev.line.len();
        if !fill.0.is_empty() && (fill.0.len() >= lines || fill.1 + len > bytes) {
            break;
        }
        fill.1 += len;
        fill.0.push(ev);
    }
    fill
}

// Fills any exporter-reported AUDIT_GAP from retained lines before resending `buf`; unrecoverable gaps drop `buf`.
async fn ship_audit(lane: &AuditLane, buf: &mut AuditBuf, shutdown: &mut watch::Receiver<bool>) {
    let mut filled = None;
    while let Some(held) = ship_audit_batch(&lane.export, &lane.dests, buf, shutdown).await {
        let first = buf.0.first().map_or(0, |e| e.seq);
        let mut fill = gap_fill(lane.replay.get(), lane.bounds, held, first);
        if fill.0.is_empty() || filled == Some(held) {
            let count = u64::try_from(buf.0.len()).unwrap_or(u64::MAX);
            record_drop(lane.export.name(), "gap", count, None);
            busbar_host::say!(2, "busbar: export '{}' audit exporter holds position {held}: the lines from {} are no longer held, {count} undelivered", lane.export.name(), held.saturating_add(1));
            *buf = (Vec::new(), 0);
            return;
        }
        filled = Some(held);
        let _ = ship_audit_batch(&lane.export, &lane.dests, &mut fill, shutdown).await;
    }
}

// Returns `Some(head)` on AUDIT_GAP while preserving `buf` for resend after gap fill.
async fn ship_audit_batch(
    export: &Export,
    destinations: &[ExportDest],
    (buf, pending_bytes): &mut AuditBuf,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<u64> {
    let (Some(first), Some(last)) = (buf.first(), buf.last()) else {
        *pending_bytes = 0;
        return None;
    };
    let count = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    let line_refs: Vec<&[u8]> = buf.iter().map(|e| e.line.as_bytes()).collect();
    let batch = xcodec::AuditBatch {
        node: first.node,
        first: first.seq,
        last: last.seq,
        prev_hash: first.prev_hash,
        last_hash: last.hash,
        lines: &line_refs,
    };
    let (mut backoff, mut attempts) = (Duration::from_millis(100), 0u32);
    loop {
        match export.deliver_audit(&batch).await {
            Ok(AuditDeliverOut::Durable(_)) => break,
            Ok(AuditDeliverOut::Append { dest, .. }) => {
                let Some(target) = find_dest(dest, destinations) else {
                    record_drop(export.name(), "refused", count, None);
                    busbar_host::say!(
                        2,
                        "busbar: export '{}' audit append referenced unknown dest {dest}",
                        export.name()
                    );
                    break;
                };
                let owned: Vec<Vec<u8>> = buf.iter().map(|e| e.line.as_bytes().to_vec()).collect();
                match append_to_dest(target, &join_ndjson(&owned), true) {
                    Ok(()) => break,
                    Err(e) => busbar_host::say!(
                        2,
                        "busbar: export '{}' durable audit append failed (retrying): {e}",
                        export.name()
                    ),
                }
            }
            Ok(AuditDeliverOut::Gap(mark)) => return Some(mark.position),
            Ok(AuditDeliverOut::Retry) => busbar_host::say!(2, "busbar: audit not durable: retry"),
            Err(e) => busbar_host::say!(2, "busbar: audit delivery failed (retrying): {e}"),
        }
        attempts = attempts.saturating_add(1);
        if *shutdown.borrow() && attempts >= 3 {
            record_drop(export.name(), "attempts_exhausted", count, None);
            busbar_host::say!(2, "busbar: export '{}' audit batch {}..={} undelivered at shutdown after {attempts} attempts", export.name(), first.seq, last.seq);
            break;
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => {}
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
    buf.clear();
    *pending_bytes = 0;
    None
}

fn unknown_exporter(name: &str, module: &str, installed: &str) -> Refusal {
    Refusal::new(
        EXPORT_INVALID,
        format!(
            "export.{name}.module: unknown exporter '{module}': no installed export plugin provides `{module}`; \
             installed: {installed}. Install the export plugin that answers to `{module}` (its identity or a former name)"
        ),
    )
}

use crate::lock_of as lock;

/// Refuses what `cfg` asks of its plugin and the plugin does not declare (`audit`: the instance `audit.to` names).
fn check_meta(cfg: &ExportConfig, meta: &ExportMeta, audit: Option<&str>) -> Result<(), Refusal> {
    let (module, streams) = (&cfg.module, &cfg.streams);
    let unsupported = |s: &&u32| meta.streams & (1u32 << **s) == 0;
    let why = if !meta.first_party && meta.scopes.iter().any(|(_, p)| p.as_ref() == "/metrics") {
        format!("third-party exporter `{module}` may not mount `/metrics`")
    } else if audit == Some(cfg.name.as_str()) && meta.audit.is_none() {
        format!("named by `audit.to`, but plugin `{module}` is not an audit destination")
    } else if let Some(s) = streams.iter().find(unsupported) {
        format!("plugin `{module}` does not support requested stream id {s}")
    } else {
        return Ok(());
    };
    Err(export_err(&cfg.name, &why))
}

impl ExportHub {
    impl_one! {
        /// The lines of the instances skipped under their `uninstalled` acceptance: no admitted image answers to their module.
        #[must_use]
        pub fn skipped(images: &[Image], settled: &Settled) -> Vec<String> { settled.skipped_exports(|module| find_export_image(images, module).is_some()) }
    }

    /// `--validate` check over configured `export.<name>` instances against admitted images.
    #[must_use]
    pub fn check(images: &[Image], settled: &Settled) -> Vec<String> {
        let (mut refusals, installed) = (Vec::new(), installed_list(images));
        let mut seen_scopes: HashSet<Box<str>> = HashSet::new();
        let (exports, audit) = (settled.exports(), settled.audit_export());
        let missing = check_audit_to(&exports, audit.as_deref()).err();
        refusals.extend(missing.map(|r| r.to_string()));
        for cfg in exports {
            let Some(img) = find_export_image(images, &cfg.module) else {
                if cfg.skip_reason.is_none() {
                    refusals.push(unknown_exporter(&cfg.name, &cfg.module, &installed).to_string());
                }
                continue;
            };
            let res = Export::describe_meta(img)
                .map_err(|r| Refusal::new(EXPORT_INVALID, r.text))
                .and_then(|meta| {
                    check_meta(&cfg, &meta, audit.as_deref())?;
                    for (_, path) in &meta.scopes {
                        if !seen_scopes.insert(path.clone()) {
                            return Err(dup_scope(&cfg.name, path));
                        }
                    }
                    let bound_dest =
                        bind_dest_paths(&cfg.settings_json, &meta.dest_paths, &cfg.destinations)
                            .map_err(|why| export_err(&cfg.name, &why))?;
                    let bound = crate::secrets::SecretCustody::bind_check(img, &bound_dest)
                        .map_err(|r| export_err(&cfg.name, &r.text))?;
                    Export::check(img, &cfg.name, bound.as_bytes(), Accept(cfg.accept))
                        .map_err(|r| export_err(&cfg.name, &r.text))
                });
            if let Err(r) = res {
                refusals.push(r.to_string());
            }
        }
        refusals
    }

    /// Opens configured `export.<name>` instances, mounts pull scopes, and starts background shippers.
    pub fn open(
        images: &[Image],
        settled: &Settled,
        opening: &Opening,
        custody: Option<&crate::secrets::SecretCustody>,
    ) -> Result<Self, Refusal> {
        let mut pull_scopes: HashMap<Box<str>, (Arc<Export>, u32)> = HashMap::new();
        let (shutdown, _) = watch::channel(false);
        let audit_replay = Arc::new(OnceLock::new());
        let (mut audit_tx, mut stream_txs, mut trace_txs, mut workers) =
            (None, Vec::new(), Vec::new(), Vec::new());
        let (audit_target, installed) = (settled.audit_export(), installed_list(images));
        let exports = settled.exports();
        check_audit_to(&exports, audit_target.as_deref())?;
        for cfg in exports {
            let Some(img) = find_export_image(images, &cfg.module) else {
                if cfg.skip_reason.is_some() {
                    continue;
                }
                return Err(unknown_exporter(&cfg.name, &cfg.module, &installed));
            };
            let pre_meta = Export::describe_meta(img)?;
            let with_dest =
                bind_dest_paths(&cfg.settings_json, &pre_meta.dest_paths, &cfg.destinations)
                    .map_err(|why| export_err(&cfg.name, &why))?;
            let (bound, secrets, trust) = match custody {
                Some(c) => c
                    .bind_config(img, &with_dest)
                    .map_err(|r| export_err(&cfg.name, &r.text))?,
                None => (with_dest, Vec::new(), HashMap::new()),
            };
            let held = opening
                .clone()
                .holding_all(secrets)
                .trusting(trust)
                .reaching(settled.private_reach(&["export", &cfg.name]));
            let opened = Arc::new(Export::open(
                img,
                &cfg.name,
                bound.as_bytes(),
                &held,
                Accept(cfg.accept),
            )?);
            let meta = opened.meta();
            check_meta(&cfg, meta, audit_target.as_deref())?;
            for (scope_id, path) in &meta.scopes {
                if pull_scopes.contains_key(path) {
                    return Err(dup_scope(&cfg.name, path));
                }
                pull_scopes.insert(path.clone(), (Arc::clone(&opened), *scope_id));
            }
            if audit_target.as_deref() == Some(cfg.name.as_str()) {
                if let Some(bounds) = meta.audit {
                    let (tx, rx) = mpsc::channel::<AuditEvent>(AUDIT_QUEUE_CAP);
                    let lane = AuditLane {
                        export: Arc::clone(&opened),
                        dests: cfg.destinations.clone(),
                        replay: Arc::clone(&audit_replay),
                        bounds: (
                            usize::try_from(bounds.max_lines).unwrap_or(64).max(2),
                            usize::try_from(bounds.max_bytes).unwrap_or(64 * 1024),
                        ),
                    };
                    let handle = spawn_audit_worker(lane, rx, shutdown.subscribe())
                        .map_err(|why| export_err(&cfg.name, &why))?;
                    workers.push(handle);
                    audit_tx = Some(Arc::new(AuditSink::new(cfg.name.clone(), tx)));
                }
            }
            let streams: Vec<u32> = if cfg.streams.is_empty() {
                (0..x::STREAM_COUNT)
                    .filter(|&s| {
                        !matches!(s, x::STREAM_CONTENT | x::STREAM_IDENTITY)
                            && meta.streams & (1u32 << s) != 0
                    })
                    .collect()
            } else {
                cfg.streams.clone()
            };
            let streams_mask: u32 = streams.iter().fold(0u32, |m, &s| m | (1u32 << s));
            for stream in streams {
                let (tx, rx) = mpsc::channel::<Vec<u8>>(STREAM_QUEUE_CAP);
                let queued_bytes = Arc::new(AtomicUsize::new(0));
                let handle = spawn_stream_worker(
                    Arc::clone(&opened),
                    stream,
                    cfg.destinations.clone(),
                    Arc::clone(&queued_bytes),
                    rx,
                    shutdown.subscribe(),
                )
                .map_err(|why| export_err(&cfg.name, &why))?;
                workers.push(handle);
                let sink = Sink::new(cfg.name.clone(), tx)
                    .with_byte_cap(queued_bytes, STREAM_QUEUE_MAX_BYTES);
                if stream == x::STREAM_TRACES {
                    trace_txs.push((sink, meta.span_records));
                } else {
                    stream_txs.push((stream, sink, cfg.fields.clone(), streams_mask));
                }
            }
        }

        let has_logs = stream_txs.iter().any(|(s, ..)| *s == x::STREAM_LOGS);
        let has_traces = !trace_txs.is_empty();
        Ok(Self {
            pull_scopes,
            audit_tx: Mutex::new(audit_tx),
            audit_replay,
            stream_txs: Mutex::new(stream_txs),
            trace_txs: Mutex::new(trace_txs),
            has_logs: AtomicBool::new(has_logs),
            has_traces: AtomicBool::new(has_traces),
            shutdown,
            workers: Mutex::new(workers),
        })
    }

    impl_one! {
        /// Returns a cloned sender for `STREAM_AUDIT` if an audit exporter is active.
        pub fn audit_sender(&self) -> Option<Arc<AuditSink>> { lock(&self.audit_tx).clone() }
        /// Lets the audit shipper read a held chain line back (set once, at boot), to fill an exporter's gap.
        pub fn replay_audit(&self, read: AuditReplay) { let _ = self.audit_replay.set(read); }
        /// Whether at least one `STREAM_LOGS` exporter is active.
        #[must_use]
        pub fn has_logs(&self) -> bool { self.has_logs.load(Ordering::Relaxed) }
        /// Whether at least one trace (`STREAM_TRACES`) exporter is active.
        #[must_use]
        pub fn has_traces(&self) -> bool { self.has_traces.load(Ordering::Relaxed) }
        /// Whether `path` is a mounted pull scrape scope (e.g. `/metrics` or `/metrics/hooks`).
        #[must_use]
        pub fn has_scope(&self, path: &str) -> bool { self.pull_scopes.contains_key(path) }
        /// Whether any pull, audit, stream, or trace exporter is active.
        #[must_use]
        pub fn has_any(&self) -> bool { !self.pull_scopes.is_empty() || lock(&self.audit_tx).is_some() || !lock(&self.stream_txs).is_empty() || self.has_traces.load(Ordering::Relaxed) }
    }

    /// Non-blocking enqueue onto all `STREAM_TRACES` exporters (choosing `span_records` vs plain payload).
    pub fn emit_trace(&self, plain: &[u8], span_record: &[u8]) {
        if !self.has_traces() {
            return;
        }
        for (sink, wants) in lock(&self.trace_txs).iter() {
            let payload = if *wants { span_record } else { plain }.to_vec();
            let len = payload.len();
            sink.send_sized(payload, len);
        }
    }

    impl_one! {
        /// Non-blocking enqueue onto all telemetry exporters subscribed to `stream`.
        pub fn emit_stream(&self, stream: u32, line: Vec<u8>) { let txs = lock(&self.stream_txs); let mut sinks = txs.iter().filter(|(s, ..)| *s == stream).peekable(); while let Some((_, sink, fields, mask)) = sinks.next() { if stream == x::STREAM_LOGS { let filtered = filter_log_line(&line, fields.as_deref(), *mask); let len = filtered.len(); sink.send_sized(filtered, len); } else if sinks.peek().is_none() { let len = line.len(); sink.send_sized(line, len); break; } else { let cloned = line.clone(); let len = cloned.len(); sink.send_sized(cloned, len); } } }
    }

    /// Renders a mounted pull scope (e.g. `/metrics` or `/metrics/hooks`) via its `KindCode::Export` plugin.
    pub fn render_scope(&self, path: &str) -> Option<RenderedScope> {
        let (export, scope) = self.pull_scopes.get(path)?;
        let mut families = crate::metrics::registry().default_families();
        // `/metrics/hooks` serves the hook families alone, as the built-in scope does.
        families.retain(|f| path != "/metrics/hooks" || crate::metrics::of_hooks(f));
        let label_vecs: Vec<Vec<LabelGroup<'_>>> = families
            .iter()
            .map(|f| {
                f.samples
                    .iter()
                    .map(|s| {
                        s.labels
                            .iter()
                            .map(|(k, v)| (k.as_str(), v.as_str()))
                            .collect()
                    })
                    .collect()
            })
            .collect();
        let sample_vecs: Vec<Vec<xcodec::SampleIn<'_>>> = families
            .iter()
            .zip(&label_vecs)
            .map(|(f, lvs)| {
                f.samples
                    .iter()
                    .zip(lvs)
                    .map(|(s, l)| xcodec::SampleIn {
                        value: s.value,
                        bound: s.bound,
                        ts_ms: 0,
                        role: s.role,
                        labels: l,
                    })
                    .collect()
            })
            .collect();
        let ins: Vec<xcodec::FamilyIn<'_>> = families
            .iter()
            .zip(&sample_vecs)
            .map(|(f, s)| xcodec::FamilyIn {
                kind: f.kind,
                name: &f.name,
                help: &f.help,
                samples: s,
            })
            .collect();
        Some(export.render(*scope, &ins).map_err(|r| r.text))
    }

    /// Closes exporter queues and joins background flushers cleanly during shutdown.
    pub fn drain(&self) {
        let _ = self.shutdown.send(true);
        self.has_logs.store(false, Ordering::Relaxed);
        self.has_traces.store(false, Ordering::Relaxed);
        lock(&self.audit_tx).take();
        lock(&self.stream_txs).clear();
        lock(&self.trace_txs).clear();
        for handle in std::mem::take(&mut *lock(&self.workers)) {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dropped_count(instance: &str, reason: &str) -> f64 {
        crate::metrics::registry()
            .default_families()
            .into_iter()
            .find(|f| f.name == "busbar_export_dropped_total")
            .and_then(|f| {
                f.samples.into_iter().find(|s| {
                    s.labels
                        .iter()
                        .any(|(k, v)| k == "instance" && v == instance)
                        && s.labels.iter().any(|(k, v)| k == "reason" && v == reason)
                })
            })
            .map_or(0.0, |s| s.value)
    }

    #[test]
    fn audit_sink_and_stream_send_count_queue_full_and_stopped_drops() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<AuditEvent>(1);
        let sink = AuditSink::new("siem_qfull_test", tx);
        let ev = |seq| AuditEvent {
            node: [0; 16],
            seq,
            prev_hash: [0; 32],
            hash: [0; 32],
            line: Arc::from("{}"),
        };
        sink.send(ev(1));
        assert!((dropped_count("siem_qfull_test", "queue_full") - 0.0).abs() < f64::EPSILON);
        assert!(!sink.dropping.load(Ordering::Relaxed));

        sink.send(ev(2));
        sink.send(ev(3));
        sink.send(ev(4));
        assert!((dropped_count("siem_qfull_test", "queue_full") - 3.0).abs() < f64::EPSILON);
        assert!(sink.dropping.load(Ordering::Relaxed));

        assert_eq!(rx.try_recv().expect("buffered").seq, 1);
        sink.send(ev(5));
        assert!(!sink.dropping.load(Ordering::Relaxed));

        drop(rx);
        sink.send(ev(6));
        assert!((dropped_count("siem_qfull_test", "stopped") - 1.0).abs() < f64::EPSILON);

        // Telemetry/trace queue-full path shares `Sink::send`.
        let (stx, _srx) = mpsc::channel::<Vec<u8>>(1);
        let stream_sink = Sink::new("otlp_qfull_test", stx);
        stream_sink.send(b"a".to_vec());
        stream_sink.send(b"b".to_vec());
        assert!((dropped_count("otlp_qfull_test", "queue_full") - 1.0).abs() < f64::EPSILON);
        assert!(stream_sink.dropping.load(Ordering::Relaxed));
    }

    fn line(seq: u64) -> AuditEvent {
        AuditEvent {
            node: [0; 16],
            seq,
            prev_hash: [0; 32],
            hash: [0; 32],
            line: Arc::from("{}"),
        }
    }

    #[test]
    fn an_audit_batch_is_one_contiguous_run_of_positions() {
        let run: AuditBuf = (vec![line(4), line(5)], 4);
        assert!(continues(&(Vec::new(), 0), &line(9)));
        assert!(continues(&run, &line(6)));
        assert!(!continues(&run, &line(7)), "a lost position ends the batch");
        assert!(
            !continues(&run, &line(5)),
            "a repeated position ends the batch"
        );
    }

    #[test]
    fn a_gap_is_filled_from_the_held_lines_after_the_exporters_head_in_bounded_batches() {
        let held: AuditReplay = Box::new(|seq| (seq >= 3).then(|| line(seq)));
        let seqs = |fill: AuditBuf| fill.0.iter().map(|e| e.seq).collect::<Vec<_>>();
        assert_eq!(seqs(gap_fill(Some(&held), (8, 1 << 20), 2, 6)), [3, 4, 5]);
        assert_eq!(seqs(gap_fill(Some(&held), (2, 1 << 20), 2, 6)), [3, 4]);
        assert_eq!(seqs(gap_fill(Some(&held), (8, 5), 2, 6)), [3, 4]);
        assert!(
            gap_fill(Some(&held), (8, 1 << 20), 1, 6).0.is_empty(),
            "position 2 is no longer held"
        );
        assert!(
            gap_fill(None, (8, 1 << 20), 2, 6).0.is_empty(),
            "nothing reads lines back"
        );
        assert!(
            gap_fill(Some(&held), (8, 1 << 20), 6, 6).0.is_empty(),
            "no gap before the batch"
        );
    }

    #[test]
    fn export_hub_has_logs_reflects_stream_logs_only() {
        let hub = ExportHub {
            pull_scopes: HashMap::new(),
            audit_tx: Mutex::new(None),
            audit_replay: Arc::new(OnceLock::new()),
            stream_txs: Mutex::new(Vec::new()),
            trace_txs: Mutex::new(Vec::new()),
            has_logs: AtomicBool::new(false),
            has_traces: AtomicBool::new(false),
            shutdown: watch::channel(false).0,
            workers: Mutex::new(Vec::new()),
        };
        assert!(!hub.has_logs(), "empty hub must report has_logs() == false");
        assert!(
            !hub.has_traces(),
            "empty hub must report has_traces() == false"
        );
        hub.has_logs.store(true, Ordering::Release);
        assert!(hub.has_logs());
        hub.drain();
        assert!(!hub.has_logs(), "drain must clear has_logs()");
    }

    #[test]
    fn appends_racing_a_rotation_lose_and_repeat_no_line() {
        const WRITERS: usize = 8;
        const LINES: usize = 160;
        let dir = std::env::temp_dir().join(format!("busbar-rotate-{}", std::process::id()));
        let dest = ExportDest {
            path: dir.join("lines.ndjson"),
            rotate_mb: 1,
            keep_files: 1,
        };
        std::thread::scope(|scope| {
            for writer in 0..WRITERS {
                let dest = &dest;
                scope.spawn(move || {
                    for at in 0..LINES {
                        let line = format!("{writer}-{at}-{}", "x".repeat(1_100));
                        append_to_dest(dest, line.as_bytes(), false).expect("appended");
                    }
                });
            }
        });
        let mut lines = Vec::new();
        for name in ["lines.ndjson", "lines.ndjson.1"] {
            let text = std::fs::read_to_string(dir.join(name)).expect("the file");
            lines.extend(text.lines().map(str::to_owned));
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(lines.len(), WRITERS * LINES);
        lines.sort_unstable();
        lines.dedup();
        assert_eq!(lines.len(), WRITERS * LINES, "every line is kept once");
    }

    mod fix1_sink {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use busbar_plugin_sdk::export as x;
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{Reply, Writer};
        use busbar_plugin_sdk::Export;

        pub static DELIVERIES: AtomicUsize = AtomicUsize::new(0);

        /// Takes every logs batch, and no audit stream.
        pub struct LogsSink;

        impl Open for LogsSink {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(LogsSink)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.schema(r#"{"type":"object"}"#);
                d.methods(x::M_DELIVER);
                d.item(x::tag::D_STREAMS, &[x::STREAM_LOGS as u8]);
            }
        }

        impl Export for LogsSink {
            async fn deliver(
                &self,
                _h: &'static Host,
                _stream: u32,
                _delivery: u64,
                _attempt: u32,
                lines: u32,
                _batch: ChainBytes,
            ) -> Result<Reply, Fail> {
                DELIVERIES.fetch_add(1, Ordering::SeqCst);
                let accepted = u64::from(lines);
                let mut reply = Reply::new();
                reply
                    .put_pod(x::tag::ACK, &x::Ack { accepted })
                    .map_err(Fail::from)?;
                Ok(reply)
            }
        }

        busbar_plugin_sdk::plugin!(Export, LogsSink, name: "engine-fix1-export");
    }

    mod fix1_transport {
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Endpoints, Open};
        use busbar_plugin_sdk::records::Out;
        use busbar_plugin_sdk::transport::ConnInfo;
        use busbar_plugin_sdk::Transport;

        pub struct IdleTransport;

        impl Open for IdleTransport {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Self)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        impl Transport for IdleTransport {
            type Session = IdleTransport;
            fn begin(
                &self,
                _h: &Host,
                _conn: &ConnInfo<'_>,
                _out: &mut Out<'_>,
            ) -> Result<Self::Session, Fail> {
                Ok(IdleTransport)
            }
        }

        busbar_plugin_sdk::plugin!(Transport, IdleTransport, name: "engine-fix1-export-transport");
    }

    /// `rest` settled beside one installed logs sink, `engine-fix1-export`.
    fn fix1_settled(rest: &str) -> (Image, Settled) {
        let linked = busbar_host::Linked {
            alias: "engine-fix1-export",
            plugin: &fix1_sink::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("the sink is admitted");
        let yaml = format!("config_version: 1\nplugins: {{ enabled: true }}\n{rest}");
        (image, busbar_config::load::read(&yaml).expect("settles"))
    }

    fn fix1_open((image, settled): (Image, Settled)) -> Result<ExportHub, Refusal> {
        let linked = busbar_host::Linked {
            alias: "engine-fix1-export-transport",
            plugin: &fix1_transport::PLUGIN,
        };
        let carrier = busbar_host::admit(linked, 0).expect("the transport is admitted");
        let transport = busbar_host::kinds::Transport::open(&carrier, "fix1-export-transport")
            .expect("the transport opens");
        let outbound = Arc::new(settled.outbound.clone());
        let opening = Opening::new(Arc::new(transport), outbound, None);
        ExportHub::open(&[image], &settled, &opening, None)
    }

    const FIX1_NOT_AUDIT: &str = "export:\n  e: { module: engine-fix1-export }\naudit: { to: e }\n";
    const FIX1_MISSING: &str =
        "export:\n  e: { module: engine-fix1-export }\naudit: { to: elsewhere }\n";

    #[test]
    fn fix1_validate_refuses_an_audit_destination_that_takes_no_audit() {
        for (yaml, named) in [
            (FIX1_NOT_AUDIT, "export.e:"),
            (FIX1_MISSING, "export.elsewhere:"),
        ] {
            let (image, settled) = fix1_settled(yaml);
            let refused = ExportHub::check(&[image], &settled);
            assert!(
                refused
                    .iter()
                    .any(|r| r.contains(named) && r.contains("audit.to")),
                "{yaml}: {refused:?}"
            );
        }
    }

    #[test]
    fn fix1_boot_refuses_an_audit_destination_that_takes_no_audit() {
        for yaml in [FIX1_NOT_AUDIT, FIX1_MISSING] {
            let opened = fix1_open(fix1_settled(yaml));
            assert!(opened.is_err(), "no audit line would ever ship: {yaml}");
        }
    }

    #[test]
    fn fix1_validate_refuses_a_stream_the_plugin_does_not_take() {
        let (image, settled) =
            fix1_settled("export:\n  e: { module: engine-fix1-export, streams: [traces] }\n");
        let refused = ExportHub::check(&[image], &settled);
        assert!(
            refused.iter().any(|r| r.contains("stream id")),
            "boot refuses what `--validate` passed: {refused:?}"
        );
    }

    #[test]
    fn fix1_a_steady_trickle_ships_before_its_batch_is_full() {
        let yaml = "export:\n  e: { module: engine-fix1-export, streams: [logs] }\n";
        let hub = fix1_open(fix1_settled(yaml)).expect("the hub opens");
        for _ in 0..60 {
            hub.emit_stream(x::STREAM_LOGS, b"{}".to_vec());
            std::thread::sleep(Duration::from_millis(20));
        }
        let shipped = fix1_sink::DELIVERIES.load(Ordering::SeqCst);
        hub.drain();
        assert!(shipped > 0, "the batch waited for a pause that never came");
    }

    #[test]
    fn open_log_file_uses_real_o_nofollow_and_appends_unaligned_line() {
        // Linux arm/aarch64 O_NOFOLLOW is 0o100000 (0x8000); 0x10000 (0o200000) is O_DIRECT,
        // which rejects unaligned writes with EINVAL and skips symlink refusal.
        assert_eq!(o_nofollow_flag("linux", "aarch64"), 0x8000);
        assert_eq!(o_nofollow_flag("linux", "arm"), 0x8000);
        assert_eq!(o_nofollow_flag("linux", "x86_64"), 0x20000);
        assert_eq!(o_nofollow_flag("macos", "aarch64"), 0x0100);

        let dir =
            std::env::temp_dir().join(format!("busbar-export-nofollow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dest = ExportDest {
            path: dir.join("requests.jsonl"),
            rotate_mb: 0,
            keep_files: 1,
        };
        append_to_dest(&dest, b"{\"ok\":1}", false).expect("unaligned append succeeds");
        let content = std::fs::read_to_string(&dest.path).expect("read appended log");
        assert_eq!(content, "{\"ok\":1}\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let target = dir.join("real-target.jsonl");
            std::fs::write(&target, b"keep\n").expect("write target");
            let link = dir.join("link.jsonl");
            std::os::unix::fs::symlink(&target, &link).expect("create symlink");
            assert!(open_log_file(&link).is_err(), "symlink refused");
            let kernel_open = OpenOptions::new()
                .create(true)
                .append(true)
                .custom_flags(O_NOFOLLOW_FLAG)
                .open(&link);
            assert!(
                kernel_open.is_err(),
                "kernel open with O_NOFOLLOW_FLAG must refuse symlink with ELOOP"
            );
            let got = std::fs::read_to_string(&target).expect("read target");
            assert_eq!(got, "keep\n");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
