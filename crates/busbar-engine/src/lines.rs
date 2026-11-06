// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `--stdio` line-carrier session and I/O loop: serves the one configured plane declaring
//! `ROUTE_LINE` over process stdin/stdout, admitted once by the data auth chain and role bindings.

use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_host::carriers::{Request, Respond};
use busbar_host::errors::Refusal;
use busbar_plugin_sdk::codec::base64url_decode;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{tag as g, Reply, Writer as _};
use busbar_plugin_sdk::transport as t;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::authn::Principal;
use crate::exchange::{LineContext, Meter};
use crate::grants::Grants;
use crate::pipeline::{Node, Serving};
use crate::snapshot::Route;

/// The carrier word of the process's own stdin/stdout.
pub const CARRIER: &str = "stdio";
const BOOT_FATAL: u16 = 9007;
const OUTPUT_QUEUE: usize = 16;
const INPUT_QUEUE: usize = 16;
const DRAIN_GRACE: Duration = Duration::from_secs(20);

static NEXT_CARRIER: AtomicU64 = AtomicU64::new(1);

/// Resolved session identity, grants, and metering group for one admitted `--stdio` session.
pub(crate) struct LineAdmission {
    pub(crate) principal: Principal,
    pub(crate) grants: Grants,
    pub(crate) subject: Option<String>,
    pub(crate) key: Option<String>,
    pub(crate) group: Option<String>,
    pub(crate) minted_via: Option<(String, String)>,
    pub(crate) ticket_record: Vec<u8>,
    pub(crate) ticketed: bool,
}

/// The environment variable a line session's credential is read from.
#[must_use]
pub fn env_credential(plane: &str) -> String {
    let word = |w: &str| -> String {
        w.chars()
            .map(|c| c.to_ascii_uppercase())
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    format!("BUSBAR_{}_{}_CREDENTIAL", word(plane), word(CARRIER))
}

/// Refusal wording when a verified identity or anonymous caller earns no `role_bindings` entry.
pub(crate) fn no_grant(env: &str, presented: bool) -> String {
    if presented {
        format!(
            "the credential in {env} authenticated, but its roles earned no enforcement key under `role_bindings`, and an ungoverned admission would widen its access. The same request over HTTP answers `insufficient_scope`."
        )
    } else {
        "the session presented no credential and the chain admits `anonymous`, but `role_bindings.anonymous` earns no enforcement key, and an ungoverned admission would widen its access. The same request over HTTP is refused as unauthenticated.".to_owned()
    }
}

/// Whether `bytes` (one trailing `\n` / `\r\n` stripped) stays one NDJSON line on the wire.
#[must_use]
pub fn one_line(bytes: &[u8]) -> bool {
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let body = body.strip_suffix(b"\r").unwrap_or(body);
    let one = !body.iter().any(|&b| b == b'\n' || b == b'\r');
    if !one {
        crate::metrics::count("busbar_line_break_refused_total", &[], 1);
    }
    one
}

enum Binding {
    Deferred,
    Bound,
    Mismatch,
    Opaque,
}

fn binding(token: &str, resource: &str) -> Binding {
    if token.starts_with(crate::tokens::KEY_PREFIX)
        || token.starts_with(crate::tokens::DELEGATE_PREFIX)
        || crate::authn::bare_ticket(token).is_some()
    {
        return Binding::Deferred;
    }
    let mut parts = token.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Binding::Opaque;
    };
    let Some(decoded) = base64url_decode(payload.as_bytes()) else {
        return Binding::Opaque;
    };
    let Ok(claims) = json::parse_value(&decoded) else {
        return Binding::Opaque;
    };
    let bound = claims.get("aud").is_some_and(|aud| {
        aud.as_str() == Some(resource)
            || aud
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(resource)))
    });
    if bound {
        Binding::Bound
    } else {
        Binding::Mismatch
    }
}

fn next_line_sync<R: std::io::BufRead>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    loop {
        let mut line = Vec::new();
        loop {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            let end = chunk.iter().position(|b| *b == b'\n');
            let take = end.map_or(chunk.len(), |i| i + 1);
            line.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            // Trailing blanks are not counted against `max`, but may only run so far past it.
            if line.trim_ascii_end().len() > max || line.len() > max.saturating_add(4096) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "a line is longer than the request body limit",
                ));
            }
            if end.is_some() {
                break;
            }
        }
        if line.is_empty() {
            return Ok(None);
        }
        let body = line.trim_ascii();
        if !body.is_empty() {
            return Ok(Some(body.to_vec()));
        }
    }
}

struct LineRespond {
    body: Vec<u8>,
    ended: bool,
    flushed: bool,
    tx: mpsc::Sender<Vec<u8>>,
}

impl LineRespond {
    fn new(tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            body: Vec::new(),
            ended: false,
            flushed: false,
            tx,
        }
    }

    async fn finish(&mut self) {
        if !self.flushed {
            self.flushed = true;
            let body = std::mem::take(&mut self.body);
            if !body.is_empty() && one_line(&body) {
                let _ = self.tx.send(body).await;
            }
        }
    }
}

impl Respond for LineRespond {
    fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let (_, body) = crate::pipeline::emitted(pieces, parts);
        self.body.extend_from_slice(body.unwrap_or_default());
        if pieces & t::E_END != 0 {
            self.ended = true;
        }
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        if self.ended && !self.flushed {
            self.finish().await;
        }
        Ok(())
    }

    fn cut(&mut self) {
        self.body.clear();
        self.ended = false;
    }
}

struct LineSession {
    node: Arc<Node>,
    servings: Arc<crate::pipeline::ServingSet>,
    serving_idx: usize,
    route: Route,
    admission: LineAdmission,
    carrier: u64,
    emit: Arc<crate::exchange::LineEmitFn>,
    stop: watch::Receiver<bool>,
    detached: Arc<tokio::sync::Semaphore>,
    out_tx: mpsc::Sender<Vec<u8>>,
}

impl LineSession {
    async fn answer(&self, line: Vec<u8>, permit: tokio::sync::OwnedSemaphorePermit) {
        let Some(serving) = self.servings.get(self.serving_idx) else {
            return;
        };
        let ctx = LineContext {
            carrier: self.carrier,
            emit: Arc::clone(&self.emit),
            stop: self.stop.clone(),
            detached: Arc::clone(&self.detached),
            permit: std::sync::Mutex::new(Some(permit)),
        };
        let id = self.node.next_line_request_id();
        let mut head = Reply::new();
        let _ = head.put_text(g::H_METHOD, "POST");
        let _ = head.put_text(g::H_PATH, "/");
        let request = Request {
            stream: id,
            head: head.as_bytes().to_vec(),
            body: line,
            ..Request::default()
        };
        let held = match &self.admission.principal {
            Principal::Key { held, .. } => Some((held, &[][..])),
            Principal::Delegate { held, ids, .. } => Some((held, ids.as_slice())),
            _ => None,
        };
        let meter = Meter {
            ledger: self.node.ledger(),
            key: self.admission.key.as_deref(),
            group: self.admission.group.as_deref(),
            keys: Some(self.node.keys()),
            held,
            operator: false,
            route_headers: self.node.route_headers_enabled(),
            minted_via: self
                .admission
                .minted_via
                .as_ref()
                .map(|(i, c)| (i.as_str(), c.as_str())),
            ticket_record: self.admission.ticket_record.as_slice(),
            ticketed: self.admission.ticketed,
            node: Some(&self.node),
            principal: Some(&self.admission.principal),
            line: Some(&ctx),
            head_timeout: self.node.upstream_timeout_duration(),
            cap: None,
        };
        let adm = &self.admission;
        let caller = (&adm.grants, adm.subject.as_deref(), &[][..]);
        let mut respond = LineRespond::new(self.out_tx.clone());
        Box::pin(crate::exchange::run(
            serving,
            &self.route,
            &request,
            id,
            caller,
            meter,
            &mut respond,
        ))
        .await;
        respond.finish().await;
    }

    async fn close(&self) {
        let Some(serving) = self.servings.get(self.serving_idx) else {
            return;
        };
        if serving.plane.methods() & p::M_ADMIN != 0 {
            let bytes = self.carrier.to_le_bytes();
            let end = serving.plane.admin(p::ADMIN_CARRIER_END, &bytes);
            let _ = Box::pin(end).await;
        }
    }
}

fn pick_line_serving(servings: &[Serving]) -> Result<Option<(usize, Route)>, String> {
    let mut found = servings
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.snapshot.line_route.clone().map(|r| (i, r)));
    let Some(first) = found.next() else {
        return Ok(None);
    };
    if let Some((other_idx, _)) = found.next() {
        let name = |i: usize| {
            servings
                .get(i)
                .map_or("", |s| crate::audit::instance_of(&s.snapshot.term))
        };
        return Err(format!(
            "the plane instances `{}` and `{}` both open a session on their first line, and the process's own stdin/stdout carries one",
            name(first.0),
            name(other_idx)
        ));
    }
    Ok(Some(first))
}

impl_one! {
    fn thread(name: &str, run: impl FnOnce() + Send + 'static) -> Result<std::thread::JoinHandle<()>, String> { std::thread::Builder::new().name(name.into()).spawn(run).map_err(|e| format!("cannot start the {name} thread: {e}")) }
    /// Waits `grace` for `units` to end, then drops the rest with every sender they hold. Returns `true` only when every unit completed without timeout or panic.
    async fn drain(units: &mut JoinSet<()>, grace: Duration) -> bool { let mut clean = true; let ended = async { while let Some(res) = units.join_next().await { if res.is_err() { clean = false; } } }; if tokio::time::timeout(grace, ended).await.is_err() { units.shutdown().await; return false; } clean }
    async fn await_writer_drain(done_rx: oneshot::Receiver<Result<(), String>>, handle: std::thread::JoinHandle<()>, grace: Duration) -> Result<(), String> { match tokio::time::timeout(grace, done_rx).await { Ok(Ok(Ok(()))) => { let _ = handle.join(); Ok(()) } Ok(Ok(Err(err))) => { let _ = handle.join(); Err(err) } Ok(Err(_)) => Err("the stdout writer stopped unexpectedly".to_owned()), Err(_) => Err("timed out waiting for stdout to drain".to_owned()) } }
}

/// Runs a `--stdio` line session on `node` until stdin EOF, an I/O failure, or a stop signal.
/// Returns process exit code `0` on clean EOF/signal shutdown, `1` on admission refusal or I/O failure.
pub fn serve_stdio(node: Arc<Node>, max_line: usize) -> Result<u8, Refusal> {
    let rt = busbar_host::rt::current_thread()
        .map_err(|e| Refusal::new(BOOT_FATAL, format!("cannot start stdio runtime: {e}")))?;
    let local = tokio::task::LocalSet::new();
    Ok(rt.block_on(local.run_until(serve_stdio_async(node, max_line))))
}

async fn serve_stdio_async(node: Arc<Node>, max_line: usize) -> u8 {
    const MAX_INFLIGHT: usize = 64;
    let servings = node.servings();
    let fail = |msg: String| {
        busbar_host::say!(2, "busbar: {msg}");
        1
    };
    let (serving_idx, route) = match pick_line_serving(&servings) {
        Ok(Some(pair)) => pair,
        Ok(None) => return fail("`--stdio`: no configured plane serves a line route".into()),
        Err(why) => return fail(format!("stdio serve refused to start: {why}")),
    };
    let Some(serving) = servings.get(serving_idx) else {
        return fail("`--stdio`: no configured plane serves a line route".into());
    };
    let plane = crate::audit::instance_of(&serving.snapshot.term).to_owned();
    let env = env_credential(&plane);
    let credential = std::env::var(&env).ok().filter(|c| !c.is_empty());
    if let Some(token) = credential.as_deref() {
        let Some(resource) = route.audience.as_deref() else {
            return fail(format!(
                "{plane} stdio serve refused to start: the credential in {env} cannot be bound to this deployment: its `{plane}:` block states no canonical resource for a {CARRIER} session to be bound to."
            ));
        };
        match binding(token, resource) {
            Binding::Deferred | Binding::Bound => {}
            Binding::Mismatch => {
                return fail(format!(
                    "{plane} stdio serve refused to start: the credential in {env} carries an audience that does not identify this resource. Request a token whose `resource` (RFC 8707) is this deployment's `{plane}.canonical_uri`."
                ));
            }
            Binding::Opaque => {
                return fail(format!(
                    "{plane} stdio serve refused to start: the credential in {env} carries no readable audience, so it cannot be shown to have been issued for this resource. A busbar-signed key or a JWT access token bound to `{plane}.canonical_uri` is required."
                ));
            }
        }
    }
    let admission = match node
        .authenticate_line(serving, &route, credential.as_deref(), &env, &plane)
        .await
    {
        Ok(adm) => adm,
        Err(sentence) => return fail(format!("{plane} stdio serve refused to start: {sentence}")),
    };

    let carrier = NEXT_CARRIER.fetch_add(1, Ordering::Relaxed);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(OUTPUT_QUEUE);
    let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<Result<(), String>>();
    let (stop_tx, stop_rx) = watch::channel(false);

    let emit_tx = out_tx.clone();
    let emit_fn: Arc<crate::exchange::LineEmitFn> = Arc::new(move |c, bytes| {
        c == carrier && one_line(bytes) && emit_tx.try_send(bytes.to_vec()).is_ok()
    });

    let out_handle = match thread("busbar-stdio-out", move || {
        let mut writer = std::io::stdout().lock();
        while let Some(mut line) = out_rx.blocking_recv() {
            if !line.ends_with(b"\n") {
                line.push(b'\n');
            }
            if let Err(e) = writer.write_all(&line).and_then(|()| writer.flush()) {
                let _ = writer_done_tx.send(Err(e.to_string()));
                return;
            }
        }
        let _ = writer_done_tx.send(Ok(()));
    }) {
        Ok(handle) => handle,
        Err(why) => return fail(why),
    };

    let (in_tx, mut in_rx) = mpsc::channel::<Result<Vec<u8>, String>>(INPUT_QUEUE);
    let (eof_tx, mut eof_rx) = watch::channel(false);
    let accepted = Arc::new(AtomicU64::new(0));
    let accepted_in = Arc::clone(&accepted);
    let reading = thread("busbar-stdio-in", move || {
        let stdin = std::io::stdin();
        let mut reader = std::io::BufReader::new(stdin.lock());
        loop {
            match next_line_sync(&mut reader, max_line) {
                Ok(Some(line)) => {
                    accepted_in.fetch_add(1, Ordering::AcqRel);
                    if in_tx.blocking_send(Ok(line)).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = eof_tx.send(true);
                    break;
                }
                Err(e) => {
                    let _ = in_tx.blocking_send(Err(e.to_string()));
                    break;
                }
            }
        }
    });
    if let Err(why) = reading {
        drop(out_tx);
        let _ = await_writer_drain(writer_done_rx, out_handle, DRAIN_GRACE).await;
        return fail(why);
    }

    let session = Arc::new(LineSession {
        node,
        servings,
        serving_idx,
        route,
        admission,
        carrier,
        emit: emit_fn,
        stop: stop_rx,
        detached: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT)),
        out_tx: out_tx.clone(),
    });
    let sig = busbar_host::carriers::wait_signal();
    tokio::pin!(sig);
    let mut units = JoinSet::new();
    let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT));
    let (mut input_err, mut output_err) = (None, None);
    let mut dispatched = 0u64;
    let completed = Arc::new(AtomicU64::new(0));
    let mut unit_panicked = false;
    let writer_err = |res: Result<Result<(), String>, oneshot::error::RecvError>| match res {
        Ok(Err(err)) => err,
        Ok(Ok(())) | Err(_) => "the stdout writer stopped".to_owned(),
    };

    loop {
        while let Some(res) = units.try_join_next() {
            if res.is_err() {
                unit_panicked = true;
            }
        }
        let line = tokio::select! {
            _ = &mut sig => break,
            res = &mut writer_done_rx => {
                output_err = Some(writer_err(res));
                break;
            }
            msg = in_rx.recv() => match msg {
                Some(Ok(line)) => line,
                Some(Err(err)) => {
                    input_err = Some(err);
                    break;
                }
                None => break,
            },
        };
        let permit = match Arc::clone(&inflight).try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => {
                let mut eof_signaled = *eof_rx.borrow();
                if eof_signaled {
                    let _ = stop_tx.send(true);
                }
                let mut eof_deadline =
                    eof_signaled.then(|| tokio::time::Instant::now() + DRAIN_GRACE);
                loop {
                    tokio::select! {
                        _ = &mut sig => break None,
                        res = &mut writer_done_rx => { output_err = Some(writer_err(res)); break None; }
                        _ = eof_rx.wait_for(|&closed| closed), if !eof_signaled => {
                            eof_signaled = true;
                            let _ = stop_tx.send(true);
                            eof_deadline = Some(tokio::time::Instant::now() + DRAIN_GRACE);
                        }
                        () = async { if let Some(at) = eof_deadline { tokio::time::sleep_until(at).await; } }, if eof_deadline.is_some() => break None,
                        p = Arc::clone(&inflight).acquire_owned() => break p.ok(),
                    }
                }
            }
        };
        let Some(permit) = permit else { break };
        dispatched += 1;
        let s = Arc::clone(&session);
        let done = Arc::clone(&completed);
        units.spawn_local(async move {
            s.answer(line, permit).await;
            done.fetch_add(1, Ordering::AcqRel);
        });
    }

    let _ = stop_tx.send(true);
    let grace = match output_err {
        Some(_) => Duration::ZERO,
        None => DRAIN_GRACE,
    };
    let drained_all = drain(&mut units, grace).await && !unit_panicked;
    session.close().await;
    drop(session);
    drop(out_tx);
    if output_err.is_none() {
        if let Err(err) = await_writer_drain(writer_done_rx, out_handle, DRAIN_GRACE).await {
            output_err = Some(err);
        }
    }
    let accepted_n = accepted.load(Ordering::Acquire);
    let completed_n = completed.load(Ordering::Acquire);
    let incomplete = !drained_all || dispatched < accepted_n || completed_n < dispatched;
    match (input_err, output_err) {
        (Some(error), _) => fail(format!("line input failed: {error}")),
        (None, Some(error)) => fail(format!("line output failed: {error}")),
        (None, None) if incomplete => fail(format!(
            "line session ended with incomplete processing (accepted={accepted_n}, dispatched={dispatched}, completed={completed_n})"
        )),
        (None, None) => 0,
    }
}

#[cfg(test)]
mod fix1_tests {
    use super::next_line_sync;

    #[test]
    fn fix1_a_line_of_blanks_is_bounded_too() {
        let blanks = " ".repeat(1 << 20);
        let read = next_line_sync(&mut blanks.as_bytes(), 16).map_err(|e| e.kind());
        assert_eq!(read, Err(std::io::ErrorKind::InvalidData));
        let read = next_line_sync(&mut &b"0123456789abcdef \r\n"[..], 16);
        let read = read.map_err(|e| e.kind());
        assert_eq!(read, Ok(Some(b"0123456789abcdef".to_vec())));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_outliving_the_grace_is_dropped_with_its_sender() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        rt.block_on(async {
            let (tx, mut rx) = mpsc::channel::<()>(1);
            let mut units = JoinSet::new();
            units.spawn(async move {
                let _held = tx;
                std::future::pending::<()>().await;
            });
            let clean = drain(&mut units, Duration::from_millis(10)).await;
            assert!(!clean, "timed-out drain must report incomplete");
            assert!(units.is_empty());
            assert_eq!(rx.recv().await, None);
        });
    }
}

#[cfg(test)]
#[path = "lines_tests.rs"]
mod lines_tests;
