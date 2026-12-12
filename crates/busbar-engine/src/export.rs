// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Export hub (Stage-2 Subsystem 2a): hosts opened `KindCode::Export` instances for
//! pull `/metrics` rendering (with first-party gate), `STREAM_AUDIT` acknowledged shipping,
//! bounded telemetry stream fan-out, and core's rotating host disk lane (`AppendRec`).

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use busbar_config::{ExportDest, Settled};
use busbar_errors::Refusal;
use busbar_host::egress::Accept;
use busbar_host::kinds::{AuditDeliverOut, DeliverOut, Export};
use busbar_host::needs::Opening;
use busbar_host::Image;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::host_side::codec::export as xcodec;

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
type LabelGroup<'a> = Vec<(&'a str, &'a str)>;

/// Process-level hub owning all opened `KindCode::Export` plugins and background shippers.
pub struct ExportHub {
    pull_scopes: PullScopes,
    audit_tx: Mutex<Option<tokio::sync::mpsc::Sender<AuditEvent>>>,
    stream_txs: Mutex<StreamSenders>,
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
                rotate_dest(dest);
            }
        }
    }
    Ok(())
}

fn rotate_dest(dest: &ExportDest) {
    let keep = dest.keep_files.max(1);
    let base = dest.path.to_string_lossy();
    let oldest = format!("{base}.{keep}");
    let _ = std::fs::remove_file(&oldest);
    for idx in (1..keep).rev() {
        let from = format!("{base}.{idx}");
        let to = format!("{base}.{}", idx + 1);
        let _ = std::fs::rename(&from, &to);
    }
    let first = format!("{base}.1");
    let _ = std::fs::rename(&dest.path, &first);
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

fn spawn_stream_worker(
    export: Arc<Export>,
    stream: u32,
    destinations: Vec<ExportDest>,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> Option<std::thread::JoinHandle<()>> {
    static NEXT_DELIVERY: AtomicU64 = AtomicU64::new(1);
    std::thread::Builder::new()
        .name(format!("busbar-export-{stream}"))
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let mut batch: Vec<Vec<u8>> = Vec::with_capacity(BATCH_MAX_LINES);
                let tick = Duration::from_millis(500);
                loop {
                    let item = if batch.is_empty() {
                        rx.recv().await
                    } else {
                        match tokio::time::timeout(tick, rx.recv()).await {
                            Ok(v) => v,
                            Err(_) => {
                                flush_stream_batch(
                                    &export,
                                    stream,
                                    &destinations,
                                    &NEXT_DELIVERY,
                                    &mut batch,
                                )
                                .await;
                                continue;
                            }
                        }
                    };
                    match item {
                        Some(line) => {
                            batch.push(line);
                            while batch.len() < BATCH_MAX_LINES {
                                match rx.try_recv() {
                                    Ok(more) => batch.push(more),
                                    Err(_) => break,
                                }
                            }
                            if batch.len() >= BATCH_MAX_LINES {
                                flush_stream_batch(
                                    &export,
                                    stream,
                                    &destinations,
                                    &NEXT_DELIVERY,
                                    &mut batch,
                                )
                                .await;
                            }
                        }
                        None => {
                            if !batch.is_empty() {
                                flush_stream_batch(
                                    &export,
                                    stream,
                                    &destinations,
                                    &NEXT_DELIVERY,
                                    &mut batch,
                                )
                                .await;
                            }
                            break;
                        }
                    }
                }
            });
        })
        .ok()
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
    if let Ok(DeliverOut::Append { dest, payload, .. }) =
        export.deliver(stream, delivery, 1, &refs).await
    {
        if let Some(target) = usize::try_from(dest)
            .ok()
            .and_then(|idx| destinations.get(idx))
        {
            let bytes = payload.unwrap_or_else(|| join_ndjson(batch));
            let _ = append_to_dest(target, &bytes, false);
        }
    }
    batch.clear();
}

fn spawn_audit_worker(
    export: Arc<Export>,
    bounds: xcodec::AuditBounds,
    destinations: Vec<ExportDest>,
    mut rx: tokio::sync::mpsc::Receiver<AuditEvent>,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("busbar-export-audit".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let max_lines = usize::try_from(bounds.max_lines).unwrap_or(64).max(2);
                let max_bytes = usize::try_from(bounds.max_bytes).unwrap_or(64 * 1024);
                let mut buf: Vec<AuditEvent> = Vec::with_capacity(max_lines.min(256));
                let tick = Duration::from_millis(250);
                loop {
                    let next = if buf.is_empty() {
                        rx.recv().await
                    } else {
                        match tokio::time::timeout(tick, rx.recv()).await {
                            Ok(v) => v,
                            Err(_) => {
                                ship_audit_batch(&export, &destinations, &mut buf).await;
                                continue;
                            }
                        }
                    };
                    match next {
                        Some(ev) => {
                            let mut bytes: usize = buf.iter().map(|e| e.line.len()).sum();
                            if !buf.is_empty()
                                && (buf.len() >= max_lines
                                    || bytes.saturating_add(ev.line.len()) > max_bytes)
                            {
                                ship_audit_batch(&export, &destinations, &mut buf).await;
                                bytes = 0;
                            }
                            bytes = bytes.saturating_add(ev.line.len());
                            buf.push(ev);
                            if buf.len() >= max_lines || bytes >= max_bytes {
                                ship_audit_batch(&export, &destinations, &mut buf).await;
                            }
                        }
                        None => {
                            if !buf.is_empty() {
                                ship_audit_batch(&export, &destinations, &mut buf).await;
                            }
                            break;
                        }
                    }
                }
            });
        })
        .ok()
}

async fn ship_audit_batch(export: &Export, destinations: &[ExportDest], buf: &mut Vec<AuditEvent>) {
    let (Some(first), Some(last)) = (buf.first(), buf.last()) else {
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
    for _ in 0..8 {
        match export.deliver_audit(&batch).await {
            Ok(AuditDeliverOut::Durable(_)) => break,
            Ok(AuditDeliverOut::Append { dest, .. }) => {
                if let Some(target) = usize::try_from(dest)
                    .ok()
                    .and_then(|idx| destinations.get(idx))
                {
                    let owned: Vec<Vec<u8>> =
                        buf.iter().map(|e| e.line.as_bytes().to_vec()).collect();
                    let bytes = join_ndjson(&owned);
                    let _ = append_to_dest(target, &bytes, true);
                }
                break;
            }
            Ok(AuditDeliverOut::Gap(_)) => break,
            Ok(AuditDeliverOut::Retry) | Err(_) => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
    buf.clear();
}

impl ExportHub {
    /// `--validate` check over configured `export.<name>` instances against admitted images.
    pub fn check(images: &[Image], settled: &Settled) -> Vec<String> {
        let mut refusals = Vec::new();
        let installed = installed_list(images);
        for cfg in settled.exports() {
            if cfg.skip_reason.is_some() {
                continue;
            }
            let Some(img) = find_export_image(images, &cfg.module) else {
                refusals.push(
                    Refusal::new(
                        EXPORT_INVALID,
                        format!(
                            "export.{}.module: unknown exporter '{}': no installed export plugin provides `{}`; \
                             installed: {installed}. Install the export plugin that answers to `{}` (its identity or a former name)",
                            cfg.name, cfg.module, cfg.module, cfg.module
                        ),
                    )
                    .to_string(),
                );
                continue;
            };
            match Export::describe_meta(img) {
                Ok(meta) => {
                    for (_, path) in &meta.scopes {
                        if path.as_ref() == "/metrics" && !meta.first_party {
                            refusals.push(
                                Refusal::new(
                                    EXPORT_INVALID,
                                    format!(
                                        "export.{}: third-party exporter `{}` may not mount `/metrics`",
                                        cfg.name, cfg.module
                                    ),
                                )
                                .to_string(),
                            );
                        }
                    }
                }
                Err(r) => {
                    refusals.push(Refusal::new(EXPORT_INVALID, r.text).to_string());
                    continue;
                }
            }
            if let Err(r) = Export::check(
                img,
                &cfg.name,
                cfg.settings_json.as_bytes(),
                Accept(cfg.accept),
            ) {
                refusals.push(
                    Refusal::new(EXPORT_INVALID, format!("export.{}: {}", cfg.name, r.text))
                        .to_string(),
                );
            }
        }
        refusals
    }

    /// Opens all configured `export.<name>` instances, mounts pull scopes (with first-party `/metrics` gate),
    /// and starts bounded push/audit shippers.
    pub fn open(images: &[Image], settled: &Settled, opening: &Opening) -> Result<Self, Refusal> {
        let mut pull_scopes: HashMap<Box<str>, (Arc<Export>, u32)> = HashMap::new();
        let mut audit_tx = None;
        let mut stream_txs = Vec::new();
        let mut workers = Vec::new();
        let audit_target = settled.audit_export();
        let installed = installed_list(images);

        for cfg in settled.exports() {
            if cfg.skip_reason.is_some() {
                continue;
            }
            let Some(img) = find_export_image(images, &cfg.module) else {
                return Err(Refusal::new(
                    EXPORT_INVALID,
                    format!(
                        "export.{}.module: unknown exporter '{}': no installed export plugin provides `{}`; \
                         installed: {installed}. Install the export plugin that answers to `{}` (its identity or a former name)",
                        cfg.name, cfg.module, cfg.module, cfg.module
                    ),
                ));
            };
            let opened = Arc::new(Export::open(
                img,
                &cfg.name,
                cfg.settings_json.as_bytes(),
                opening,
                Accept(cfg.accept),
            )?);
            let meta = opened.meta();
            for (scope_id, path) in &meta.scopes {
                if path.as_ref() == "/metrics" && !meta.first_party {
                    return Err(Refusal::new(
                        EXPORT_INVALID,
                        format!(
                            "export.{}: third-party exporter `{}` may not mount `/metrics`",
                            cfg.name, cfg.module
                        ),
                    ));
                }
                pull_scopes.insert(path.clone(), (Arc::clone(&opened), *scope_id));
            }
            if audit_target.as_deref() == Some(cfg.name.as_str()) {
                if let Some(bounds) = meta.audit {
                    let (tx, rx) = tokio::sync::mpsc::channel::<AuditEvent>(AUDIT_QUEUE_CAP);
                    if let Some(handle) = spawn_audit_worker(
                        Arc::clone(&opened),
                        bounds,
                        cfg.destinations.clone(),
                        rx,
                    ) {
                        workers.push(handle);
                        audit_tx = Some(tx);
                    }
                }
            }
            for &stream in &cfg.streams {
                if meta.streams & (1u32 << stream) == 0 {
                    continue;
                }
                let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(STREAM_QUEUE_CAP);
                if let Some(handle) =
                    spawn_stream_worker(Arc::clone(&opened), stream, cfg.destinations.clone(), rx)
                {
                    workers.push(handle);
                    stream_txs.push((stream, tx));
                }
            }
        }

        Ok(Self {
            pull_scopes,
            audit_tx: Mutex::new(audit_tx),
            stream_txs: Mutex::new(stream_txs),
            workers: Mutex::new(workers),
        })
    }

    /// Returns a cloned sender for `STREAM_AUDIT` if an audit exporter is active.
    pub fn audit_sender(&self) -> Option<tokio::sync::mpsc::Sender<AuditEvent>> {
        self.audit_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Non-blocking enqueue onto all telemetry exporters subscribed to `stream`.
    pub fn emit_stream(&self, stream: u32, line: Vec<u8>) {
        let guard = self
            .stream_txs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (s, tx) in guard.iter() {
            if *s == stream {
                let _ = tx.try_send(line.clone());
            }
        }
    }

    /// Renders a mounted pull scope (e.g. `/metrics` or `/metrics/hooks`) via its `KindCode::Export` plugin.
    pub fn render_scope(&self, path: &str) -> Option<RenderedScope> {
        let (export, scope) = self.pull_scopes.get(path)?;
        let families = crate::metrics::registry().families(("pool", "model"));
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
        self.audit_tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.stream_txs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let workers =
            std::mem::take(&mut *self.workers.lock().unwrap_or_else(PoisonError::into_inner));
        for handle in workers {
            let _ = handle.join();
        }
    }
}
