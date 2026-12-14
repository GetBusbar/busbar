// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Export hub (Stage-2 Subsystem 2a): hosts opened `KindCode::Export` instances for
//! pull `/metrics` rendering (with first-party gate), `STREAM_AUDIT` acknowledged shipping,
//! bounded telemetry stream fan-out, and core's rotating host disk lane (`AppendRec`).

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use busbar_config::{ExportDest, Settled};
use busbar_errors::Refusal;
use busbar_host::egress::Accept;
use busbar_host::kinds::{AuditDeliverOut, DeliverOut, Export};
use busbar_host::needs::Opening;
use busbar_host::Image;
use busbar_plugin_sdk::export as x;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::host_side::codec::export as xcodec;
use busbar_plugin_sdk::json::{self, JsonValueMutTrait as _};

const EXPORT_INVALID: u16 = 3131;
const STREAM_QUEUE_CAP: usize = 4096;
const AUDIT_QUEUE_CAP: usize = 8192;
const BATCH_MAX_LINES: usize = 256;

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

type PullScopes = HashMap<Box<str>, (Arc<Export>, u32)>;
type StreamSenders = Vec<(u32, tokio::sync::mpsc::Sender<Vec<u8>>)>;
type TraceSenders = Vec<(tokio::sync::mpsc::Sender<Vec<u8>>, bool)>;
type LabelGroup<'a> = Vec<(&'a str, &'a str)>;

/// Process-level hub owning all opened `KindCode::Export` plugins and background shippers.
pub struct ExportHub {
    pull_scopes: PullScopes,
    audit_tx: Mutex<Option<tokio::sync::mpsc::Sender<AuditEvent>>>,
    stream_txs: Mutex<StreamSenders>,
    trace_txs: Mutex<TraceSenders>,
    has_traces: AtomicBool,
    shutdown: tokio::sync::watch::Sender<bool>,
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for ExportHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportHub")
            .field("pull_scopes", &self.pull_scopes.len())
            .finish()
    }
}

fn find_export_image<'a>(images: &'a [Image], module: &str) -> Option<&'a Image> {
    images
        .iter()
        .find(|img| img.kind == KindCode::Export && img.answers_to(module))
}

fn installed_list(images: &[Image]) -> String {
    let names: Vec<&str> = images
        .iter()
        .filter(|i| i.kind == KindCode::Export)
        .map(|i| i.alias.as_ref())
        .collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

fn append_to_dest(dest: &ExportDest, bytes: &[u8], durable: bool) -> std::io::Result<()> {
    if let Some(parent) = dest.path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&dest.path)?;
    file.write_all(bytes)?;
    if !bytes.ends_with(b"\n") {
        file.write_all(b"\n")?;
    }
    if durable {
        file.sync_all()?;
    }
    let max_bytes = dest.rotate_mb.saturating_mul(1024 * 1024);
    if max_bytes > 0 {
        if let Ok(meta) = file.metadata() {
            if meta.len() >= max_bytes {
                drop(file);
                if let Err(e) = rotate_dest(dest) {
                    // The batch is already written and fsynced; report rotation fault without re-appending duplicates.
                    crate::metrics::count(
                        "busbar_export_disk_faults_total",
                        &[("instance", "disk"), ("fault", "rename")],
                        1,
                    );
                    eprintln!(
                        "busbar: export disk rotation failed for '{}': {e}",
                        dest.path.display()
                    );
                }
            }
        }
    }
    Ok(())
}

fn rotate_dest(dest: &ExportDest) -> std::io::Result<()> {
    let keep = dest.keep_files.max(1);
    let base = dest.path.to_string_lossy();
    let oldest = format!("{base}.{keep}");
    match std::fs::remove_file(&oldest) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    for idx in (1..keep).rev() {
        let from = format!("{base}.{idx}");
        let to = format!("{base}.{}", idx + 1);
        match std::fs::rename(&from, &to) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let first = format!("{base}.1");
    std::fs::rename(&dest.path, &first)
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
        let mut cursor = &mut doc;
        for (pos, seg) in segs.iter().enumerate() {
            if pos + 1 == segs.len() {
                if let Some(slot) = cursor.as_object_mut().and_then(|o| o.get_mut(seg)) {
                    *slot = token.clone();
                }
            } else if let Some(next) = cursor.as_object_mut().and_then(|o| o.get_mut(seg)) {
                cursor = next;
            } else {
                break;
            }
        }
    }
    json::to_string(&doc).map_err(|e| format!("cannot encode exporter settings: {e}"))
}

fn join_ndjson(lines: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = lines.iter().map(|l| l.len() + 1).sum();
    let mut out = Vec::with_capacity(total);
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
        Ok(Err(why)) => {
            let _ = handle.join();
            Err(why)
        }
        Err(_) => {
            let _ = handle.join();
            Err(format!("worker '{name}' exited during runtime init"))
        }
    }
}

fn spawn_stream_worker(
    export: Arc<Export>,
    stream: u32,
    destinations: Vec<ExportDest>,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<std::thread::JoinHandle<()>, String> {
    static NEXT_DELIVERY: AtomicU64 = AtomicU64::new(1);
    spawn_rt(format!("busbar-export-{stream}"), async move {
        let mut batch = Vec::with_capacity(BATCH_MAX_LINES);
        let tick = Duration::from_millis(200);
        loop {
            let item = if *shutdown.borrow() {
                rx.try_recv().ok()
            } else if batch.is_empty() {
                tokio::select! {
                    biased;
                    v = rx.recv() => v,
                    _ = shutdown.changed() => rx.try_recv().ok(),
                }
            } else {
                tokio::select! {
                    biased;
                    v = rx.recv() => v,
                    _ = shutdown.changed() => rx.try_recv().ok(),
                    () = tokio::time::sleep(tick) => {
                        flush_stream_batch(&export, stream, &destinations, &NEXT_DELIVERY, &mut batch).await;
                        continue;
                    }
                }
            };
            let Some(line) = item else {
                if !batch.is_empty() {
                    flush_stream_batch(&export, stream, &destinations, &NEXT_DELIVERY, &mut batch)
                        .await;
                }
                break;
            };
            batch.push(line);
            while batch.len() < BATCH_MAX_LINES {
                let Ok(more) = rx.try_recv() else { break };
                batch.push(more);
            }
            if batch.len() >= BATCH_MAX_LINES || *shutdown.borrow() {
                flush_stream_batch(&export, stream, &destinations, &NEXT_DELIVERY, &mut batch)
                    .await;
            }
        }
    })
}

async fn flush_stream_batch(
    export: &Export,
    stream: u32,
    destinations: &[ExportDest],
    next_delivery: &AtomicU64,
    batch: &mut Vec<Vec<u8>>,
) {
    let refs: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
    let delivery = next_delivery.fetch_add(1, Ordering::Relaxed);
    match export.deliver(stream, delivery, 1, &refs).await {
        Ok(DeliverOut::Append { dest, payload, .. }) => {
            if let Some(target) = usize::try_from(dest)
                .ok()
                .and_then(|i| i.checked_sub(1))
                .and_then(|i| destinations.get(i))
            {
                let bytes = payload.unwrap_or_else(|| join_ndjson(batch));
                if let Err(e) = append_to_dest(target, &bytes, false) {
                    eprintln!("busbar: export '{}' disk append failed: {e}", export.name());
                }
            }
        }
        Ok(DeliverOut::Ack { .. }) => {}
        Err(why) => {
            eprintln!(
                "busbar: export '{}' stream {stream} deliver failed: {why}",
                export.name()
            );
        }
    }
    batch.clear();
}

fn spawn_audit_worker(
    export: Arc<Export>,
    bounds: xcodec::AuditBounds,
    destinations: Vec<ExportDest>,
    mut rx: tokio::sync::mpsc::Receiver<AuditEvent>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<std::thread::JoinHandle<()>, String> {
    spawn_rt("busbar-export-audit".into(), async move {
        let max_lines = usize::try_from(bounds.max_lines).unwrap_or(64).max(2);
        let max_bytes = usize::try_from(bounds.max_bytes).unwrap_or(64 * 1024);
        let mut buf: Vec<AuditEvent> = Vec::with_capacity(max_lines.min(256));
        let mut pending_bytes: usize = 0;
        let tick = Duration::from_millis(250);
        loop {
            let next = if *shutdown.borrow() {
                rx.try_recv().ok()
            } else if buf.is_empty() {
                tokio::select! {
                    biased;
                    v = rx.recv() => v,
                    _ = shutdown.changed() => rx.try_recv().ok(),
                }
            } else {
                tokio::select! {
                    biased;
                    v = rx.recv() => v,
                    _ = shutdown.changed() => rx.try_recv().ok(),
                    () = tokio::time::sleep(tick) => {
                        ship_audit_batch(&export, &destinations, &mut buf, &mut pending_bytes, &mut shutdown).await;
                        continue;
                    }
                }
            };
            let Some(ev) = next else {
                if !buf.is_empty() {
                    ship_audit_batch(
                        &export,
                        &destinations,
                        &mut buf,
                        &mut pending_bytes,
                        &mut shutdown,
                    )
                    .await;
                }
                break;
            };
            let ev_len = ev.line.len();
            if !buf.is_empty()
                && (buf.len() >= max_lines || pending_bytes.saturating_add(ev_len) > max_bytes)
            {
                ship_audit_batch(
                    &export,
                    &destinations,
                    &mut buf,
                    &mut pending_bytes,
                    &mut shutdown,
                )
                .await;
            }
            if ev_len > max_bytes {
                eprintln!(
                    "busbar: export '{}' audit line ({ev_len} bytes) exceeds exporter max_bytes ({max_bytes}); shipping solo",
                    export.name()
                );
            }
            pending_bytes = pending_bytes.saturating_add(ev_len);
            buf.push(ev);
            if buf.len() >= max_lines || pending_bytes >= max_bytes {
                ship_audit_batch(
                    &export,
                    &destinations,
                    &mut buf,
                    &mut pending_bytes,
                    &mut shutdown,
                )
                .await;
            }
        }
    })
}

async fn ship_audit_batch(
    export: &Export,
    destinations: &[ExportDest],
    buf: &mut Vec<AuditEvent>,
    pending_bytes: &mut usize,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) {
    let (Some(first), Some(last)) = (buf.first(), buf.last()) else {
        *pending_bytes = 0;
        return;
    };
    let line_refs: Vec<&[u8]> = buf.iter().map(|e| e.line.as_bytes()).collect();
    let batch = xcodec::AuditBatch {
        node: first.node,
        first: first.seq,
        last: last.seq,
        prev_hash: first.prev_hash,
        last_hash: last.hash,
        lines: &line_refs,
    };
    let mut backoff = Duration::from_millis(100);
    let mut attempts = 0u32;
    loop {
        match export.deliver_audit(&batch).await {
            Ok(AuditDeliverOut::Durable(_)) => break,
            Ok(AuditDeliverOut::Append { dest, .. }) => {
                let Some(target) = usize::try_from(dest)
                    .ok()
                    .and_then(|idx| idx.checked_sub(1))
                    .and_then(|idx| destinations.get(idx))
                else {
                    eprintln!(
                        "busbar: export '{}' audit append referenced unknown dest {dest}",
                        export.name()
                    );
                    break;
                };
                let owned: Vec<Vec<u8>> = buf.iter().map(|e| e.line.as_bytes().to_vec()).collect();
                let bytes = join_ndjson(&owned);
                match append_to_dest(target, &bytes, true) {
                    Ok(()) => break,
                    Err(e) => {
                        eprintln!(
                            "busbar: export '{}' durable audit append failed (retrying): {e}",
                            export.name()
                        );
                    }
                }
            }
            Ok(AuditDeliverOut::Gap(mark)) => {
                eprintln!(
                    "busbar: export '{}' audit exporter reported sequence gap at {:?} while shipping {}..={}",
                    export.name(),
                    mark,
                    first.seq,
                    last.seq
                );
                break;
            }
            Ok(AuditDeliverOut::Retry) | Err(_) => {}
        }
        attempts = attempts.saturating_add(1);
        if *shutdown.borrow() && attempts >= 3 {
            eprintln!(
                "busbar: export '{}' audit batch {}..={} undelivered at shutdown after {attempts} attempts",
                export.name(),
                first.seq,
                last.seq
            );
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

fn export_err(name: &str, text: &str) -> Refusal {
    Refusal::new(EXPORT_INVALID, format!("export.{name}: {text}"))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn check_metrics_gate(
    name: &str,
    module: &str,
    meta: &busbar_host::kinds::ExportMeta,
) -> Result<(), Refusal> {
    if !meta.first_party && meta.scopes.iter().any(|(_, p)| p.as_ref() == "/metrics") {
        let msg = format!("third-party exporter `{module}` may not mount `/metrics`");
        return Err(export_err(name, &msg));
    }
    Ok(())
}

impl ExportHub {
    /// `--validate` check over configured `export.<name>` instances against admitted images.
    #[must_use]
    pub fn check(images: &[Image], settled: &Settled) -> Vec<String> {
        let (mut refusals, installed) = (Vec::new(), installed_list(images));
        let mut seen_scopes: HashSet<Box<str>> = HashSet::new();
        for cfg in settled.exports() {
            let Some(img) = find_export_image(images, &cfg.module) else {
                if cfg.skip_reason.is_none() {
                    refusals.push(unknown_exporter(&cfg.name, &cfg.module, &installed).to_string());
                }
                continue;
            };
            let res = Export::describe_meta(img)
                .map_err(|r| Refusal::new(EXPORT_INVALID, r.text))
                .and_then(|meta| {
                    check_metrics_gate(&cfg.name, &cfg.module, &meta)?;
                    for (_, path) in &meta.scopes {
                        if !seen_scopes.insert(path.clone()) {
                            return Err(export_err(
                                &cfg.name,
                                &format!("duplicate scrape path `{path}` already mounted"),
                            ));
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

    /// Opens all configured `export.<name>` instances, mounts pull scopes (with first-party `/metrics` gate),
    /// and starts bounded push/audit shippers.
    ///
    /// # Errors
    /// Returns a [`Refusal`] when an exporter image is missing, fails secret binding, or refuses to open.
    pub fn open(
        images: &[Image],
        settled: &Settled,
        opening: &Opening,
        custody: Option<&crate::secrets::SecretCustody>,
    ) -> Result<Self, Refusal> {
        let mut pull_scopes: HashMap<Box<str>, (Arc<Export>, u32)> = HashMap::new();
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let (mut audit_tx, mut stream_txs, mut trace_txs, mut workers) =
            (None, Vec::new(), Vec::new(), Vec::new());
        let (audit_target, installed) = (settled.audit_export(), installed_list(images));
        for cfg in settled.exports() {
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
                Some(c) => c.bind_config(img, &with_dest).map_err(|r| {
                    Refusal::new(EXPORT_INVALID, format!("export.{}: {}", cfg.name, r.text))
                })?,
                None => (with_dest, Vec::new(), std::collections::HashMap::new()),
            };
            let held = opening.clone().holding_all(secrets).trusting(trust);
            let opened = Arc::new(Export::open(
                img,
                &cfg.name,
                bound.as_bytes(),
                &held,
                Accept(cfg.accept),
            )?);
            let meta = opened.meta();
            check_metrics_gate(&cfg.name, &cfg.module, meta)?;
            for (scope_id, path) in &meta.scopes {
                if pull_scopes.contains_key(path) {
                    return Err(export_err(
                        &cfg.name,
                        &format!("duplicate scrape path `{path}` already mounted"),
                    ));
                }
                pull_scopes.insert(path.clone(), (Arc::clone(&opened), *scope_id));
            }
            if audit_target.as_deref() == Some(cfg.name.as_str()) {
                if let Some(bounds) = meta.audit {
                    let (tx, rx) = tokio::sync::mpsc::channel::<AuditEvent>(AUDIT_QUEUE_CAP);
                    let handle = spawn_audit_worker(
                        Arc::clone(&opened),
                        bounds,
                        cfg.destinations.clone(),
                        rx,
                        shutdown.subscribe(),
                    )
                    .map_err(|why| export_err(&cfg.name, &why))?;
                    workers.push(handle);
                    audit_tx = Some(tx);
                }
            }
            let streams: Vec<u32> = if cfg.streams.is_empty() {
                (0..x::STREAM_COUNT)
                    .filter(|&s| {
                        s != x::STREAM_CONTENT
                            && s != x::STREAM_IDENTITY
                            && meta.streams & (1u32 << s) != 0
                    })
                    .collect()
            } else {
                for &s in &cfg.streams {
                    if meta.streams & (1u32 << s) == 0 {
                        return Err(export_err(
                            &cfg.name,
                            &format!(
                                "plugin `{}` does not support requested stream id {s}",
                                cfg.module
                            ),
                        ));
                    }
                }
                cfg.streams.clone()
            };
            for stream in streams {
                let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(STREAM_QUEUE_CAP);
                let handle = spawn_stream_worker(
                    Arc::clone(&opened),
                    stream,
                    cfg.destinations.clone(),
                    rx,
                    shutdown.subscribe(),
                )
                .map_err(|why| export_err(&cfg.name, &why))?;
                workers.push(handle);
                if stream == x::STREAM_TRACES {
                    trace_txs.push((tx, meta.span_records));
                } else {
                    stream_txs.push((stream, tx));
                }
            }
        }

        let has_traces = !trace_txs.is_empty();
        Ok(Self {
            pull_scopes,
            audit_tx: Mutex::new(audit_tx),
            stream_txs: Mutex::new(stream_txs),
            trace_txs: Mutex::new(trace_txs),
            has_traces: AtomicBool::new(has_traces),
            shutdown,
            workers: Mutex::new(workers),
        })
    }

    /// Returns a cloned sender for `STREAM_AUDIT` if an audit exporter is active.
    pub fn audit_sender(&self) -> Option<tokio::sync::mpsc::Sender<AuditEvent>> {
        lock(&self.audit_tx).clone()
    }

    /// Whether at least one trace (`STREAM_TRACES`) exporter is active.
    #[must_use]
    pub fn has_traces(&self) -> bool {
        self.has_traces.load(Ordering::Relaxed)
    }

    /// Non-blocking enqueue onto all `STREAM_TRACES` exporters (choosing `span_records` vs plain payload).
    pub fn emit_trace(&self, plain: &[u8], span_record: &[u8]) {
        if !self.has_traces() {
            return;
        }
        for (tx, wants_span_record) in lock(&self.trace_txs).iter() {
            let bytes = if *wants_span_record {
                span_record.to_vec()
            } else {
                plain.to_vec()
            };
            let _ = tx.try_send(bytes);
        }
    }

    /// Non-blocking enqueue onto all telemetry exporters subscribed to `stream`.
    pub fn emit_stream(&self, stream: u32, line: Vec<u8>) {
        for (s, tx) in lock(&self.stream_txs).iter() {
            if *s == stream {
                let _ = tx.try_send(line.clone());
            }
        }
    }

    /// Whether `path` is a mounted pull scrape scope (e.g. `/metrics` or `/metrics/hooks`).
    #[must_use]
    pub fn has_scope(&self, path: &str) -> bool {
        self.pull_scopes.contains_key(path)
    }

    /// Renders a mounted pull scope (e.g. `/metrics` or `/metrics/hooks`) via its `KindCode::Export` plugin.
    pub fn render_scope(&self, path: &str) -> Option<RenderedScope> {
        let (export, scope) = self.pull_scopes.get(path)?;
        let families = crate::metrics::registry().default_families();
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
                    .map(|(s, labels)| xcodec::SampleIn {
                        value: s.value,
                        bound: s.bound,
                        ts_ms: 0,
                        role: s.role,
                        labels: labels.as_slice(),
                    })
                    .collect()
            })
            .collect();
        let family_ins: Vec<xcodec::FamilyIn<'_>> = families
            .iter()
            .zip(&sample_vecs)
            .map(|(f, samples)| xcodec::FamilyIn {
                kind: f.kind,
                name: &f.name,
                help: &f.help,
                samples: samples.as_slice(),
            })
            .collect();
        Some(export.render(*scope, &family_ins).map_err(|r| r.text))
    }

    /// Closes exporter queues and joins background flushers cleanly during shutdown.
    pub fn drain(&self) {
        let _ = self.shutdown.send(true);
        self.has_traces.store(false, Ordering::Relaxed);
        lock(&self.audit_tx).take();
        lock(&self.stream_txs).clear();
        lock(&self.trace_txs).clear();
        for handle in std::mem::take(&mut *lock(&self.workers)) {
            let _ = handle.join();
        }
    }
}
