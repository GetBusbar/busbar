// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Long-lived plane channels (`CHANNEL`, `CH_READY`, `DEMUX`, `EX_MSG` — both `CARRIER_STDIO` child
//! processes and `CARRIER_DEFAULT` held HTTP/SSE streams) and instance-local session signaling
//! (`DETACH`, `SIGNAL`, `DX_BROADCAST`).

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    {Arc, Mutex, Weak},
};

use busbar_host::{
    carriers::{complete, Upstream},
    kinds::{Event, Plane, Transport},
};
use busbar_plugin_sdk::host_side::codec::plane::answer::Call;
use busbar_plugin_sdk::host_side::codec::plane::encode_chan_attach;
use busbar_plugin_sdk::host_side::codec::plane::out::PlaneOut;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, U32Rec, U64Rec, Writer as _};
use busbar_plugin_sdk::secure::SecureVec;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};

use crate::{
    exchange::{has_field, join_prefix, walk},
    pipeline::warn,
    snapshot::Member,
};

type ChanKey = (String, String, Option<String>);
type MintedLines<'a> = &'a [(Box<str>, SecureVec)];

const CORE_HEADERS: [&str; 3] = ["accept-encoding", "content-length", "transfer-encoding"];
const CRED_HEADERS: [&str; 3] = ["authorization", "proxy-authorization", "cookie"];
const SIGNAL_CHANNEL_CAP: usize = 64;
const SLOT_CHANNEL_CAP: usize = 64;
const MAX_CHANNEL_ENTRIES: usize = 1024;

/// One `CHANNEL` intent stated by a plane.
#[derive(Clone, Debug)]
pub(crate) struct ChannelAsk {
    pub(crate) exchange: u32,
    pub(crate) carrier: u32,
    pub(crate) flags: u32,
    pub(crate) framing: u32,
    pub(crate) key: String,
    pub(crate) head: Vec<u8>,
}

/// One `EX_MSG` intent stated by a plane toward a channel exchange.
#[derive(Clone, Debug)]
pub(crate) struct ExMsgAsk {
    pub(crate) exchange: u32,
    pub(crate) flags: u32,
    pub(crate) bytes: Vec<u8>,
}

/// One inbound event delivered to an attached channel session.
#[derive(Debug)]
pub(crate) enum ChannelMsg {
    Message { bytes: Vec<u8>, final_ask: bool },
    Died(String),
}

struct SignalSub {
    id: u64,
    subject: Option<String>,
    tx: mpsc::Sender<(u32, Vec<u8>)>,
}

/// Instance-local registry of `DETACH`ed sessions awaiting `SIGNAL` or `DX_BROADCAST`.
#[derive(Default)]
pub(crate) struct SignalHub {
    next_id: AtomicU64,
    dropped: AtomicU64,
    subs: Mutex<HashMap<Vec<u8>, Vec<SignalSub>>>,
}

impl std::fmt::Debug for SignalHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignalHub(..)")
    }
}

impl SignalHub {
    pub(crate) fn register(self: &Arc<Self>, key: Vec<u8>, subject: Option<&str>) -> SignalGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::channel(SIGNAL_CHANNEL_CAP);
        if let Ok(mut map) = self.subs.lock() {
            map.entry(key.clone()).or_default().push(SignalSub {
                id,
                subject: subject.map(str::to_owned),
                tx,
            });
        }
        SignalGuard {
            hub: Arc::clone(self),
            key,
            id,
            rx,
        }
    }

    pub(crate) fn signal(&self, flags: u32, key: &[u8], caller_subject: Option<&str>) {
        let caller_only = flags & p::LK_CALLER != 0;
        self.deliver(key, p::P_SIGNAL, key, caller_only.then_some(caller_subject));
    }

    pub(crate) fn broadcast(&self, key: &[u8], msg: &[u8], per_caller: Option<&str>) {
        self.deliver(key, p::P_SIGNAL | p::P_TEXT, msg, per_caller.map(Some));
    }

    fn deliver(
        &self,
        key: &[u8],
        piece_flags: u32,
        payload: &[u8],
        subject_filter: Option<Option<&str>>,
    ) {
        let Ok(mut map) = self.subs.lock() else {
            return;
        };
        let Some(list) = map.get_mut(key) else {
            return;
        };
        let mut sent = 0u32;
        list.retain(|sub| {
            if sent >= p::MAX_FANOUT || subject_filter.is_some_and(|w| sub.subject.as_deref() != w)
            {
                return true;
            }
            sent += 1;
            match sub.tx.try_send((piece_flags, payload.to_vec())) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    crate::metrics::count("busbar_plane_channel_slot_full_total", &[], 1);
                    true
                }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            }
        });
        if list.is_empty() {
            map.remove(key);
        }
    }

    fn unregister(&self, key: &[u8], id: u64) {
        if let Ok(mut map) = self.subs.lock() {
            if let Some(list) = map.get_mut(key) {
                list.retain(|sub| sub.id != id);
                if list.is_empty() {
                    map.remove(key);
                }
            }
        }
    }
}

/// Active `DETACH` registration; unregisters automatically on drop.
pub(crate) struct SignalGuard {
    hub: Arc<SignalHub>,
    key: Vec<u8>,
    id: u64,
    rx: mpsc::Receiver<(u32, Vec<u8>)>,
}

impl SignalGuard {
    pub(crate) async fn recv(&mut self) -> Option<(u32, Vec<u8>)> {
        self.rx.recv().await
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        self.hub.unregister(&self.key, self.id);
    }
}

struct ChannelEntry {
    generation: u64,
    framing: u32,
    serial: bool,
    writer: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    ready_tx: watch::Sender<Option<Result<Vec<u8>, String>>>,
    ready_rx: watch::Receiver<Option<Result<Vec<u8>, String>>>,
    first_tx: watch::Sender<Option<Result<(), String>>>,
    first_rx: watch::Receiver<Option<Result<(), String>>>,
    heard_first: bool,
    greet_slot: Option<u64>,
    next_slot: u64,
    watch_count: usize,
    waiters: usize,
    slots: HashMap<u64, mpsc::Sender<ChannelMsg>>,
    ask_line: VecDeque<u64>,
    serial_sem: Arc<Semaphore>,
    child: Option<Arc<Mutex<Option<Child>>>>,
    dead: Option<String>,
}

/// Per-serving hub of active long-lived upstream channels (stdio children and held HTTP/SSE streams).
#[derive(Default)]
pub(crate) struct ChannelHub {
    next_gen: AtomicU64,
    entries: Mutex<HashMap<ChanKey, ChannelEntry>>,
}

impl std::fmt::Debug for ChannelHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelHub(..)")
    }
}

fn kill_child(child_arc: Option<Arc<Mutex<Option<Child>>>>) {
    if let Some(mut c) = child_arc.and_then(|a| a.lock().ok()?.take()) {
        let _ = c.kill();
        let _ = c.wait();
    }
}

impl Drop for ChannelHub {
    fn drop(&mut self) {
        if let Ok(mut map) = self.entries.lock() {
            for (_, entry) in map.drain() {
                drop(entry.writer);
                kill_child(entry.child);
            }
        }
    }
}

/// One session's attachment to a channel in [`ChannelHub`].
pub(crate) struct Attachment {
    hub: Arc<ChannelHub>,
    chan_key: ChanKey,
    generation: u64,
    slot: u64,
    exchange: u32,
    greet: bool,
    watch_only: bool,
    framing: u32,
    serial: bool,
    ready_tail: Vec<u8>,
    writer: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    serial_sem: Arc<Semaphore>,
    held_permit: Option<OwnedSemaphorePermit>,
    rx: mpsc::Receiver<ChannelMsg>,
}

impl Attachment {
    pub(crate) fn exchange(&self) -> u32 {
        self.exchange
    }

    pub(crate) fn is_watch(&self) -> bool {
        self.watch_only
    }

    pub(crate) fn attach_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Reply::new();
        encode_chan_attach(
            &mut out,
            self.generation,
            self.slot,
            self.greet,
            &self.ready_tail,
        )
        .map_err(|_| "CH_ATTACH does not fit".to_owned())?;
        Ok(out.as_bytes().to_vec())
    }

    pub(crate) fn mark_ready(&self, tail: &[u8]) {
        self.hub
            .mark_ready(&self.chan_key, self.generation, tail.to_vec());
    }

    pub(crate) async fn send(&mut self, flags: u32, payload: &[u8]) -> Result<(), String> {
        if self.watch_only {
            return Err("CH_WATCH attachment may not write to channel".into());
        }
        let is_ask = flags & p::MSG_ASK != 0;
        if is_ask && self.serial && self.held_permit.is_none() {
            let permit = Arc::clone(&self.serial_sem)
                .acquire_owned()
                .await
                .map_err(|_| "channel closed".to_owned())?;
            self.held_permit = Some(permit);
        }
        if is_ask {
            self.hub
                .push_ask(&self.chan_key, self.generation, self.slot);
        }
        let Some(writer) = &self.writer else {
            return Ok(());
        };
        let bytes = frame_outbound(self.framing, payload);
        writer
            .try_send(bytes)
            .map_err(|_| "channel writer full or closed".to_owned())
    }

    pub(crate) async fn recv(&mut self) -> Option<ChannelMsg> {
        let msg = self.rx.recv().await?;
        if let ChannelMsg::Message {
            final_ask: true, ..
        } = &msg
        {
            self.held_permit = None;
        }
        Some(msg)
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.held_permit = None;
        self.hub
            .detach(&self.chan_key, self.generation, self.slot, self.watch_only);
    }
}

struct WaitGuard<'a> {
    hub: &'a ChannelHub,
    chan_key: ChanKey,
    generation: u64,
    active: bool,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.hub.release_waiter(&self.chan_key, self.generation);
        }
    }
}

fn frame_outbound(framing: u32, payload: &[u8]) -> Vec<u8> {
    if framing == p::CH_FRAME_NDJSON {
        let mut line = Vec::with_capacity(payload.len() + 1);
        line.extend_from_slice(payload);
        if !line.ends_with(b"\n") {
            line.push(b'\n');
        }
        line
    } else {
        payload.to_vec()
    }
}

/// Extracts an optional `W_UPSTREAM` override from a `CH_WATCH` channel's nested head records.
pub(crate) fn watch_upstream(head: &[u8]) -> Option<String> {
    for rec in Records::new(head).flatten() {
        if rec.tag == g::FACT_TEXT {
            if let Ok((fact, text)) = rec.pod_tail::<busbar_plugin_sdk::records::FactTextRec>() {
                if fact.key == p::W_UPSTREAM {
                    return std::str::from_utf8(text).ok().map(str::to_owned);
                }
            }
        }
    }
    None
}

async fn wait_watch<T: Clone>(
    rx: &mut watch::Receiver<Option<Result<T, String>>>,
    secs: u64,
    closed: &str,
    timed_out: &str,
) -> Result<T, String> {
    tokio::time::timeout(std::time::Duration::from_secs(secs), async {
        loop {
            if let Some(res) = rx.borrow().clone() {
                return res;
            }
            if rx.changed().await.is_err() {
                return Err(closed.to_owned());
            }
        }
    })
    .await
    .map_err(|_| timed_out.to_owned())?
}

#[derive(Default)]
struct HttpReadState {
    framing: u32,
    framer: SseFramer,
    ndjson_buf: Vec<u8>,
    ended: bool,
    failed_msg: Option<String>,
}

impl HttpReadState {
    fn on_event(&mut self, ev: Event<'_>, delivered: &mut Vec<Vec<u8>>) {
        match ev {
            Event::Head { end, head, .. } => {
                let status = head
                    .flatten()
                    .find(|r| r.tag == g::H_STATUS)
                    .and_then(|r| r.pod::<U32Rec>().ok())
                    .map_or(0, |s| s.value);
                if !(200..300).contains(&status) {
                    self.failed_msg = Some(format!("channel upstream answered status {status}"));
                }
                self.ended |= end;
            }
            Event::Body { bytes, .. } if !bytes.is_empty() => match self.framing {
                p::CH_FRAME_SSE => {
                    if let Err(msg) = self.framer.push(bytes, delivered) {
                        (self.failed_msg, self.ended) = (Some(msg.to_owned()), true);
                    }
                }
                p::CH_FRAME_NDJSON => {
                    if self.ndjson_buf.len().saturating_add(bytes.len()) > MAX_FRAME_BYTES {
                        self.ndjson_buf.clear();
                        self.failed_msg =
                            Some("channel ndjson line exceeded max frame length".to_owned());
                        self.ended = true;
                        return;
                    }
                    self.ndjson_buf.extend_from_slice(bytes);
                    while let Some(pos) = self.ndjson_buf.iter().position(|&b| b == b'\n') {
                        let mut line: Vec<u8> = self.ndjson_buf.drain(..=pos).collect();
                        while matches!(line.last(), Some(b'\n' | b'\r')) {
                            line.pop();
                        }
                        if !line.is_empty() {
                            delivered.push(line);
                        }
                    }
                }
                _ => delivered.push(bytes.to_vec()),
            },
            Event::End(_) | Event::Reset(_) => self.ended = true,
            _ => {}
        }
    }
}

async fn wait_closed(rx: &mut watch::Receiver<Option<Result<Vec<u8>, String>>>) {
    while !matches!(&*rx.borrow(), Some(Err(_))) && rx.changed().await.is_ok() {}
}

impl Attachment {
    fn from_entry(
        hub: &Arc<ChannelHub>,
        chan_key: ChanKey,
        entry: &mut ChannelEntry,
        exchange: u32,
        (watch_only, greet): (bool, bool),
        ready_tail: Vec<u8>,
    ) -> Self {
        let (slot, rx) = if watch_only {
            entry.watch_count += 1;
            (0, mpsc::channel(1).1)
        } else {
            entry.next_slot += 1;
            let slot = entry.next_slot;
            let (tx, rx) = mpsc::channel(SLOT_CHANNEL_CAP);
            entry.slots.insert(slot, tx);
            if greet {
                entry.greet_slot = Some(slot);
            }
            (slot, rx)
        };
        Self {
            hub: Arc::clone(hub),
            chan_key,
            generation: entry.generation,
            slot,
            exchange,
            greet,
            watch_only,
            framing: entry.framing,
            serial: entry.serial,
            ready_tail,
            writer: (!watch_only).then(|| entry.writer.clone()).flatten(),
            serial_sem: Arc::clone(&entry.serial_sem),
            held_permit: None,
            rx,
        }
    }
}

impl ChannelHub {
    /// Attaches a session exchange to the shared channel for `(member.upstream, ask.key, subject?)`.
    pub(crate) async fn attach(
        self: &Arc<Self>,
        runtime: (Arc<Plane>, Arc<Transport>, Arc<SignalHub>),
        member: &Member,
        minted: &[(Box<str>, SecureVec)],
        subject: Option<&str>,
        ask: &ChannelAsk,
    ) -> Result<Attachment, String> {
        let (plane, transport, signals) = runtime;
        let watch_only = ask.flags & p::CH_WATCH != 0;
        let per_caller = if ask.flags & p::CH_PER_CALLER != 0 {
            Some(subject.unwrap_or_default().to_owned())
        } else {
            None
        };
        let chan_key: ChanKey = (member.upstream.clone(), ask.key.clone(), per_caller);
        let serial = ask.flags & p::CH_SERIAL != 0;

        enum Action {
            Attached(Attachment),
            WaitReady {
                generation: u64,
                ready_rx: watch::Receiver<Option<Result<Vec<u8>, String>>>,
                first_rx: watch::Receiver<Option<Result<(), String>>>,
            },
            Spawn {
                generation: u64,
                attachment: Attachment,
                first_rx: watch::Receiver<Option<Result<(), String>>>,
            },
        }

        let action = {
            let mut map = self
                .entries
                .lock()
                .map_err(|_| "channel hub poisoned".to_owned())?;
            if map.get(&chan_key).is_some_and(|e| e.dead.is_some()) {
                map.remove(&chan_key);
            }
            if let Some(entry) = map.get_mut(&chan_key) {
                let ready = (!watch_only)
                    .then(|| entry.ready_rx.borrow().clone())
                    .flatten();
                if watch_only && entry.heard_first {
                    Action::Attached(Attachment::from_entry(
                        self,
                        chan_key.clone(),
                        entry,
                        ask.exchange,
                        (true, false),
                        Vec::new(),
                    ))
                } else if let Some(Ok(tail)) = ready {
                    Action::Attached(Attachment::from_entry(
                        self,
                        chan_key.clone(),
                        entry,
                        ask.exchange,
                        (false, false),
                        tail,
                    ))
                } else {
                    entry.waiters += 1;
                    Action::WaitReady {
                        generation: entry.generation,
                        ready_rx: entry.ready_rx.clone(),
                        first_rx: entry.first_rx.clone(),
                    }
                }
            } else {
                if map.len() >= MAX_CHANNEL_ENTRIES {
                    return Err(format!(
                        "channel hub entry limit ({MAX_CHANNEL_ENTRIES}) reached"
                    ));
                }
                let generation = self.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
                let (ready_tx, ready_rx) = watch::channel(None);
                let (first_tx, first_rx) = watch::channel(None);
                let mut entry = ChannelEntry {
                    generation,
                    framing: ask.framing,
                    serial,
                    writer: None,
                    ready_tx,
                    ready_rx,
                    first_tx,
                    first_rx: first_rx.clone(),
                    heard_first: false,
                    greet_slot: None,
                    next_slot: 0,
                    watch_count: 0,
                    waiters: 0,
                    slots: HashMap::new(),
                    ask_line: VecDeque::new(),
                    serial_sem: Arc::new(Semaphore::new(1)),
                    child: None,
                    dead: None,
                };
                let attachment = Attachment::from_entry(
                    self,
                    chan_key.clone(),
                    &mut entry,
                    ask.exchange,
                    (watch_only, !watch_only),
                    Vec::new(),
                );
                map.insert(chan_key.clone(), entry);
                Action::Spawn {
                    generation,
                    attachment,
                    first_rx,
                }
            }
        };

        match action {
            Action::Attached(att) => Ok(att),
            Action::Spawn {
                generation,
                attachment,
                mut first_rx,
            } => {
                let spawned = if ask.carrier == p::CARRIER_STDIO {
                    self.spawn_stdio(
                        (Arc::clone(&plane), Arc::clone(&signals)),
                        (chan_key.clone(), generation, ask.framing),
                        member,
                    )
                } else {
                    self.spawn_http(
                        (
                            Arc::clone(&plane),
                            Arc::clone(&transport),
                            Arc::clone(&signals),
                        ),
                        (chan_key.clone(), generation, ask.framing),
                        (member, minted, &ask.head),
                    )
                };
                match spawned {
                    Ok(writer) => {
                        let mut att = attachment;
                        if !att.watch_only {
                            att.writer = writer;
                            return Ok(att);
                        }
                        // CH_WATCH opener: wait for first message (bounded); Drop cleans up on error/cancel.
                        wait_watch(
                            &mut first_rx,
                            10,
                            "channel closed before first message",
                            "channel open timed out",
                        )
                        .await?;
                        Ok(att)
                    }
                    Err(why) => {
                        self.mark_dead(&chan_key, generation, &why);
                        Err(why)
                    }
                }
            }
            Action::WaitReady {
                generation,
                mut ready_rx,
                mut first_rx,
            } => {
                let mut guard = WaitGuard {
                    hub: self,
                    chan_key: chan_key.clone(),
                    generation,
                    active: true,
                };
                let tail = if watch_only {
                    wait_watch(
                        &mut first_rx,
                        10,
                        "channel closed before first message",
                        "channel open timed out",
                    )
                    .await?;
                    Vec::new()
                } else {
                    wait_watch(
                        &mut ready_rx,
                        15,
                        "channel closed while greeting",
                        "channel greeting timed out",
                    )
                    .await?
                };
                let mut map = self
                    .entries
                    .lock()
                    .map_err(|_| "channel hub poisoned".to_owned())?;
                let entry = map
                    .get_mut(&chan_key)
                    .filter(|e| e.generation == generation)
                    .ok_or_else(|| "channel died before attachment".to_owned())?;
                if let Some(why) = &entry.dead {
                    return Err(why.clone());
                }
                entry.waiters = entry.waiters.saturating_sub(1);
                guard.active = false;
                Ok(Attachment::from_entry(
                    self,
                    chan_key,
                    entry,
                    ask.exchange,
                    (watch_only, false),
                    tail,
                ))
            }
        }
    }

    fn spawn_stdio(
        self: &Arc<Self>,
        runtime: (Arc<Plane>, Arc<SignalHub>),
        spec: (ChanKey, u64, u32),
        member: &Member,
    ) -> Result<Option<std::sync::mpsc::SyncSender<Vec<u8>>>, String> {
        let (plane, signals) = runtime;
        let (chan_key, generation, framing) = spec;
        let spec = member
            .command
            .as_ref()
            .ok_or_else(|| format!("member `{}` has no configured command", member.name))?;
        let program = spec
            .argv
            .first()
            .ok_or_else(|| format!("member `{}` has empty command argv", member.name))?;
        validate_stdio_command(&member.name, program, spec)?;
        let mut cmd = Command::new(program);
        cmd.args(&spec.argv[1..]).env_clear();
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn stdio child `{}`: {e}", member.name))?;
        let mut stdin = child.stdin.take().ok_or("stdio child stdin missing")?;
        let stdout = child.stdout.take().ok_or("stdio child stdout missing")?;
        let child_arc = Arc::new(Mutex::new(Some(child)));
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(SLOT_CHANNEL_CAP);
        self.with_entry(&chan_key, generation, |entry| {
            entry.writer = Some(tx.clone());
            entry.child = Some(Arc::clone(&child_arc));
        });
        let child_in = Arc::clone(&child_arc);
        let _ = std::thread::Builder::new()
            .name("busbar-ch-in".into())
            .spawn(move || {
                while let Ok(bytes) = rx.recv() {
                    if stdin.write_all(&bytes).is_err() || stdin.flush().is_err() {
                        break;
                    }
                }
                drop(stdin);
                kill_child(Some(child_in));
            });
        let hub: Weak<ChannelHub> = Arc::downgrade(self);
        let child_out = Arc::clone(&child_arc);
        let _ = std::thread::Builder::new()
            .name("busbar-ch-out".into())
            .spawn(move || {
                use std::io::Read as _;
                let dead = |why: &str| {
                    if let Some(h) = hub.upgrade() {
                        h.mark_dead(&chan_key, generation, why);
                    }
                };
                let mut reader = BufReader::new(stdout);
                let mut line = Vec::new();
                loop {
                    line.clear();
                    match (&mut reader)
                        .take((MAX_FRAME_BYTES + 1) as u64)
                        .read_until(b'\n', &mut line)
                    {
                        Ok(0) => return dead("stdio child closed stdout"),
                        Ok(_) => {
                            if line.len() > MAX_FRAME_BYTES && line.last() != Some(&b'\n') {
                                dead("stdio line exceeded max frame length");
                                kill_child(Some(child_out));
                                return;
                            }
                            while matches!(line.last(), Some(b'\n' | b'\r')) {
                                line.pop();
                            }
                            if framing == p::CH_FRAME_NDJSON && line.is_empty() {
                                continue;
                            }
                            let Some(h) = hub.upgrade() else {
                                kill_child(Some(child_out));
                                return;
                            };
                            h.dispatch_inbound(
                                &plane,
                                &signals,
                                &chan_key,
                                generation,
                                framing,
                                line.clone(),
                            );
                        }
                        Err(e) => return dead(&format!("stdio child read failed: {e}")),
                    }
                }
            });
        Ok(Some(tx))
    }

    fn spawn_http(
        self: &Arc<Self>,
        runtime: (Arc<Plane>, Arc<Transport>, Arc<SignalHub>),
        spec: (ChanKey, u64, u32),
        req: (&Member, MintedLines<'_>, &[u8]),
    ) -> Result<Option<std::sync::mpsc::SyncSender<Vec<u8>>>, String> {
        let (plane, transport, signals) = runtime;
        let (chan_key, generation, framing) = spec;
        let (member, minted, head_raw) = req;
        let mut method = String::from("GET");
        let mut path = String::from("/");
        let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
        let mut body = Vec::new();
        for rec in Records::new(head_raw).flatten() {
            match rec.tag {
                g::H_METHOD => {
                    if let Ok(m) = rec.text() {
                        m.clone_into(&mut method);
                    }
                }
                g::H_PATH => {
                    if let Ok(p_str) = rec.text() {
                        p_str.clone_into(&mut path);
                    }
                }
                g::PAIR => {
                    if let Ok((n, v)) = rec.pair() {
                        headers.push((n.to_owned(), v.to_vec()));
                    }
                }
                p::tag::UP_BODY => body.extend_from_slice(rec.body),
                _ => {}
            }
        }
        let mut head = Reply::new();
        let mut full = false;
        let joined = join_prefix(&member.prefix, &path, false);
        full |= head.put_text(g::H_METHOD, &method).is_err();
        full |= head.put_text(g::H_PATH, &joined).is_err();
        full |= head.put_text(g::H_AUTHORITY, &member.authority).is_err();
        full |= head.put_text(g::H_SCHEME, &member.scheme).is_err();
        for (name, value) in &headers {
            if !CORE_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h))
                && !minted.iter().any(|(m, _)| m.eq_ignore_ascii_case(name))
            {
                full |= head.put_pair(g::PAIR, name, value).is_err();
            }
        }
        full |= head
            .put_pair(g::PAIR, "accept-encoding", b"identity")
            .is_err();
        // Enforce BUSBAR-3146: never send credentials in cleartext over http://, ws://, or non-TLS without acceptance.
        let is_cred = |(n, v): (&str, &[u8])| {
            !v.is_empty() && CRED_HEADERS.iter().any(|h| n.eq_ignore_ascii_case(h))
        };
        let in_clear = !minted.is_empty()
            || member.credential.is_some()
            || headers.iter().any(|(n, v)| is_cred((n, v)))
            || transport
                .defaults()
                .any(|(n, v)| !has_field(head.as_bytes(), n) && is_cred((n, v)));
        if let Some((_, msg)) = member.plaintext_refusal(in_clear) {
            return Err(msg.into());
        }
        for (name, value) in minted {
            full |= head.put_pair(g::PAIR, name, value.as_slice()).is_err();
        }
        if let Some(cred) = member.credential.as_ref().filter(|_| minted.is_empty()) {
            full |= head
                .put_pair(g::PAIR, "authorization", cred.0.as_bytes())
                .is_err();
        }
        for (name, value) in transport.defaults() {
            if !has_field(head.as_bytes(), name) {
                full |= head.put_pair(g::PAIR, name, value).is_err();
            }
        }
        if !body.is_empty() {
            let len = U64Rec {
                value: body.len() as u64,
            };
            full |= head.put_pod(g::H_BODY_LEN, &len).is_err();
        }
        if full {
            return Err("channel request head does not fit".into());
        }
        let (head_bytes, host, port, tls) = (
            head.as_bytes().to_vec(),
            member.host.clone(),
            member.port,
            member.tls.clone(),
        );
        let reach = if member.private_reach {
            busbar_host::egress::Reach::Private
        } else {
            busbar_host::egress::Reach::Public
        };
        let mut stop_rx = self
            .entries
            .lock()
            .ok()
            .and_then(|m| {
                m.get(&chan_key)
                    .filter(|e| e.generation == generation)
                    .map(|e| e.ready_rx.clone())
            })
            .ok_or_else(|| "channel entry missing before http spawn".to_owned())?;
        let hub: Weak<ChannelHub> = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("busbar-ch-sse".into())
            .spawn(move || {
                let _ = complete(async move {
                    let dead = |why: &str| {
                        if let Some(h) = hub.upgrade() {
                            h.mark_dead(&chan_key, generation, why);
                        }
                    };
                    if hub.upgrade().is_none() {
                        return;
                    }
                    let setup = async {
                        let mut up = Upstream::dial_judged(
                            &transport,
                            &host,
                            port,
                            tls.as_ref(),
                            reach,
                            None,
                        )
                        .await
                        .map_err(|e| format!("channel dial failed: {e}"))?;
                        up.send(&head_bytes, &body)
                            .await
                            .map_err(|e| format!("channel send failed: {e}"))?;
                        Ok::<_, String>(up)
                    };
                    let mut up = tokio::select! {
                        biased;
                        () = wait_closed(&mut stop_rx) => return,
                        res = setup => match res {
                            Ok(up) => up,
                            Err(e) => return dead(&e),
                        },
                    };
                    let mut st = HttpReadState {
                        framing,
                        ..Default::default()
                    };
                    loop {
                        let mut delivered = Vec::new();
                        let more = {
                            let mut on_ev = |ev: Event<'_>| st.on_event(ev, &mut delivered);
                            tokio::select! {
                                biased;
                                () = wait_closed(&mut stop_rx) => return,
                                res = up.read(&mut on_ev) => res,
                            }
                        };
                        let Some(h) = hub.upgrade() else {
                            return;
                        };
                        for msg in delivered {
                            h.dispatch_inbound(
                                &plane, &signals, &chan_key, generation, framing, msg,
                            );
                        }
                        if let Some(why) = st.failed_msg.take() {
                            return h.mark_dead(&chan_key, generation, &why);
                        }
                        match more {
                            Ok(true) if !st.ended => continue,
                            Ok(_) => {
                                return h.mark_dead(&chan_key, generation, "channel stream ended")
                            }
                            Err(e) => {
                                return h.mark_dead(
                                    &chan_key,
                                    generation,
                                    &format!("channel read failed: {e}"),
                                );
                            }
                        }
                    }
                });
            })
            .map_err(|e| format!("failed to spawn channel thread: {e}"))?;
        Ok(None)
    }

    fn dispatch_inbound(
        &self,
        plane: &Plane,
        signals: &SignalHub,
        chan_key: &ChanKey,
        generation: u64,
        framing: u32,
        msg: Vec<u8>,
    ) {
        // Check greeting state first.
        let greet_tx = {
            let Ok(mut map) = self.entries.lock() else {
                return;
            };
            let Some(entry) = map.get_mut(chan_key).filter(|e| e.generation == generation) else {
                return;
            };
            if !entry.heard_first {
                entry.heard_first = true;
                let _ = entry.first_tx.send(Some(Ok(())));
            }
            entry
                .greet_slot
                .and_then(|gs| entry.slots.get(&gs).cloned().map(|tx| (gs, tx)))
        };
        if let Some((gs, tx)) = greet_tx {
            self.deliver_slot(chan_key, generation, gs, &tx, msg, false);
            return;
        }
        // Post-greeting: ask the plane's pure `demux`.
        let mut buf = Plane::buffer();
        let answer = match plane.demux(&mut buf, &chan_key.1, &msg) {
            Ok(ans) => ans,
            Err(why) => {
                warn(&format!("channel demux failed: {why}"));
                return;
            }
        };
        let mut routed: Option<(u64, u32, Vec<u8>)> = None;
        if let Err(why) = walk(plane, Call::Demux, &answer, &mut |item| {
            if let PlaneOut::Demux { slot, flags, tail } = item {
                routed = Some((slot, flags, tail.to_vec()));
            }
        }) {
            warn(&format!("channel demux answer invalid: {why}"));
            return;
        }
        let Some((slot, flags, tail)) = routed else {
            warn(&format!(
                "channel demux dropped message (no DEMUX record) on key `{}`",
                chan_key.1
            ));
            return;
        };
        if slot != 0 {
            let final_ask = flags & p::DX_FINAL != 0;
            let tx = {
                let Ok(mut map) = self.entries.lock() else {
                    return;
                };
                let Some(entry) = map.get_mut(chan_key).filter(|e| e.generation == generation)
                else {
                    return;
                };
                if let Some(pos) = final_ask
                    .then(|| entry.ask_line.iter().position(|&s| s == slot))
                    .flatten()
                {
                    entry.ask_line.remove(pos);
                }
                entry.slots.get(&slot).cloned()
            };
            if let Some(tx) = tx {
                self.deliver_slot(chan_key, generation, slot, &tx, msg, final_ask);
            }
        } else if flags & p::DX_OUTSTANDING != 0 {
            let (tx, fallback_writer) = {
                let Ok(map) = self.entries.lock() else {
                    return;
                };
                let Some(entry) = map.get(chan_key).filter(|e| e.generation == generation) else {
                    return;
                };
                let first = entry
                    .ask_line
                    .front()
                    .copied()
                    .and_then(|s| entry.slots.get(&s).cloned().map(|tx| (s, tx)));
                (first, entry.writer.clone())
            };
            if let Some((s, tx)) = tx {
                self.deliver_slot(chan_key, generation, s, &tx, msg, false);
            } else if let Some(writer) = fallback_writer.filter(|_| !tail.is_empty()) {
                if writer.try_send(frame_outbound(framing, &tail)).is_err() {
                    self.mark_dead(chan_key, generation, "channel writer full or closed");
                }
            }
        } else if flags & p::DX_BROADCAST != 0 && !tail.is_empty() {
            signals.broadcast(&tail, &msg, chan_key.2.as_deref());
        }
    }

    fn deliver_slot(
        &self,
        chan_key: &ChanKey,
        generation: u64,
        slot: u64,
        tx: &mpsc::Sender<ChannelMsg>,
        bytes: Vec<u8>,
        final_ask: bool,
    ) {
        if let Err(err) = tx.try_send(ChannelMsg::Message { bytes, final_ask }) {
            if matches!(err, mpsc::error::TrySendError::Full(_)) {
                crate::metrics::count("busbar_plane_channel_slot_full_total", &[], 1);
            }
            self.detach(chan_key, generation, slot, false);
        }
    }

    fn with_entry(&self, chan_key: &ChanKey, generation: u64, f: impl FnOnce(&mut ChannelEntry)) {
        if let Ok(mut map) = self.entries.lock() {
            if let Some(entry) = map.get_mut(chan_key).filter(|e| e.generation == generation) {
                f(entry);
            }
        }
    }

    fn mark_ready(&self, chan_key: &ChanKey, generation: u64, tail: Vec<u8>) {
        self.with_entry(chan_key, generation, |entry| {
            entry.greet_slot = None;
            let _ = entry.ready_tx.send(Some(Ok(tail)));
        });
    }

    fn push_ask(&self, chan_key: &ChanKey, generation: u64, slot: u64) {
        self.with_entry(chan_key, generation, |entry| entry.ask_line.push_back(slot));
    }

    fn reap_if<'a>(
        &self,
        chan_key: &ChanKey,
        generation: u64,
        f: impl FnOnce(&mut ChannelEntry) -> Option<&'a str>,
    ) {
        let mut child_to_kill = None;
        if let Ok(mut map) = self.entries.lock() {
            let reason = map
                .get_mut(chan_key)
                .filter(|e| e.generation == generation)
                .and_then(f)
                .map(str::to_owned);
            if let Some(why) = reason {
                if let Some(mut entry) = map.remove(chan_key) {
                    if entry.dead.is_none() {
                        entry.dead = Some(why.clone());
                    }
                    entry.writer = None;
                    let _ = entry.ready_tx.send(Some(Err(why.clone())));
                    let _ = entry.first_tx.send(Some(Err(why.clone())));
                    for (_, tx) in entry.slots.drain() {
                        let _ = tx.try_send(ChannelMsg::Died(why.clone()));
                    }
                    child_to_kill = entry.child.take();
                }
            }
        }
        kill_child(child_to_kill);
    }

    fn release_waiter(&self, chan_key: &ChanKey, generation: u64) {
        self.reap_if(chan_key, generation, |e| {
            e.waiters = e.waiters.saturating_sub(1);
            (e.slots.is_empty() && e.watch_count == 0 && e.waiters == 0)
                .then_some("all channel attachments detached")
        });
    }

    fn detach(&self, chan_key: &ChanKey, generation: u64, slot: u64, watch_only: bool) {
        self.reap_if(chan_key, generation, |e| {
            if watch_only {
                e.watch_count = e.watch_count.saturating_sub(1);
            } else if slot != 0 {
                e.slots.remove(&slot);
                e.ask_line.retain(|&s| s != slot);
                if e.greet_slot == Some(slot) {
                    e.greet_slot = None;
                    return Some("greeting session ended before CH_READY");
                }
            }
            (e.slots.is_empty() && e.watch_count == 0 && e.waiters == 0)
                .then_some("all channel attachments detached")
        });
    }

    fn mark_dead(&self, chan_key: &ChanKey, generation: u64, why: &str) {
        self.reap_if(chan_key, generation, |_| Some(why));
    }
}

/// Maximum single line / event size for stdio, NDJSON, and SSE channel framers (4 MiB).
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Incremental WHATWG SSE event framer (`CH_FRAME_SSE`).
#[derive(Default)]
struct SseFramer {
    buf: Vec<u8>,
    saw_first: bool,
    event: Option<String>,
    data: Vec<String>,
    data_bytes: usize,
}

impl SseFramer {
    fn clear_buf(&mut self) {
        self.buf.clear();
        self.data.clear();
        self.data_bytes = 0;
    }

    fn push(&mut self, bytes: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), &'static str> {
        if self.buf.len().saturating_add(bytes.len()) > MAX_FRAME_BYTES {
            self.clear_buf();
            return Err("channel sse line exceeded max frame length");
        }
        self.buf.extend_from_slice(bytes);
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let raw: Vec<u8> = self.buf.drain(..=pos).collect();
            let text = String::from_utf8_lossy(raw.strip_suffix(b"\n").unwrap_or(&raw));
            let mut line = text.strip_suffix('\r').unwrap_or(&text);
            if !self.saw_first {
                self.saw_first = true;
                line = line.strip_prefix('\u{FEFF}').unwrap_or(line);
            }
            if line.is_empty() {
                self.flush_event(out);
            } else if !line.starts_with(':') {
                let (field, val) = line
                    .split_once(':')
                    .map_or((line, ""), |(f, v)| (f, v.strip_prefix(' ').unwrap_or(v)));
                match field {
                    "event" => self.event = Some(val.to_owned()),
                    "data" => {
                        let next = self.data_bytes.saturating_add(val.len()).saturating_add(1);
                        if next > MAX_FRAME_BYTES || self.data.len() >= 65_536 {
                            self.clear_buf();
                            return Err("channel sse event exceeded max frame length");
                        }
                        self.data_bytes = next;
                        self.data.push(val.to_owned());
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn flush_event(&mut self, out: &mut Vec<Vec<u8>>) {
        let ev = self.event.take();
        self.data_bytes = 0;
        if self.data.is_empty() {
            return;
        }
        let data = std::mem::take(&mut self.data);
        match ev.as_deref() {
            None | Some("" | "message") => out.push(data.join("\n").into_bytes()),
            Some(name) => {
                out.push(format!("event: {name}\ndata: {}", data.join("\ndata: ")).into_bytes())
            }
        }
    }
}

/// Defense-in-depth validation for operator-configured stdio child commands (`config.yaml` origin only):
/// rejects empty program names, NUL/control characters in executable/cwd/argv, and invalid environment keys.
fn validate_stdio_command(
    member: &str,
    program: &str,
    spec: &busbar_config::StdioCommand,
) -> Result<(), String> {
    let ctl = |s: &str| s.chars().any(char::is_control);
    let bad_env =
        |(k, v): &(String, String)| k.is_empty() || k.contains('=') || ctl(k) || v.contains('\0');
    let err = if program.trim().is_empty() || ctl(program) {
        "has invalid stdio command program"
    } else if spec.argv.iter().any(|a| ctl(a)) {
        "command argv contains control character"
    } else if spec.cwd.as_deref().is_some_and(|c| c.is_empty() || ctl(c)) {
        "command cwd is invalid"
    } else if spec.env.iter().any(bad_env) {
        "command env entry is invalid"
    } else {
        return Ok(());
    };
    Err(format!("member `{member}` {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_framer_caps_oversized_line_and_event() {
        let mut framer = SseFramer::default();
        let mut out = Vec::new();
        let huge = vec![b'a'; MAX_FRAME_BYTES + 1];
        assert!(framer.push(&huge, &mut out).is_err());
        assert!(out.is_empty());
        let mut framer2 = SseFramer::default();
        let empty_flood = "data:\n".repeat(70_000);
        assert!(framer2.push(empty_flood.as_bytes(), &mut out).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn stdio_command_validation_rejects_control_chars_and_nul() {
        let ok = busbar_config::StdioCommand {
            argv: vec!["/usr/bin/env".into(), "foo".into()],
            cwd: Some("/tmp".into()),
            env: vec![("KEY".into(), "val".into())],
        };
        assert!(validate_stdio_command("m", &ok.argv[0], &ok).is_ok());
        assert!(validate_stdio_command("m", "bad\nprog", &ok).is_err());
        let bad_arg = busbar_config::StdioCommand {
            argv: vec!["/bin/true".into(), "a\0b".into()],
            cwd: None,
            env: Vec::new(),
        };
        assert!(validate_stdio_command("m", &bad_arg.argv[0], &bad_arg).is_err());
        let bad_nl = busbar_config::StdioCommand {
            argv: vec!["/bin/true".into(), "a\nb".into()],
            cwd: None,
            env: Vec::new(),
        };
        assert!(validate_stdio_command("m", &bad_nl.argv[0], &bad_nl).is_err());
        let bad_env = busbar_config::StdioCommand {
            argv: vec!["/bin/true".into()],
            cwd: None,
            env: vec![("A=B".into(), "1".into())],
        };
        assert!(validate_stdio_command("m", &bad_env.argv[0], &bad_env).is_err());
    }

    #[tokio::test]
    async fn signal_hub_channel_is_bounded_and_counts_drops() {
        let slot_full_metric = || {
            crate::metrics::registry()
                .default_families()
                .into_iter()
                .find(|f| f.name == "busbar_plane_channel_slot_full_total")
                .and_then(|f| f.samples.into_iter().next())
                .map_or(0.0, |s| s.value)
        };
        let metric_before = slot_full_metric();
        let hub = Arc::new(SignalHub::default());
        let mut guard = hub.register(b"topic".to_vec(), Some("alice"));
        let extra = 5u32;
        for i in 0..(SIGNAL_CHANNEL_CAP + extra as usize) {
            hub.broadcast(b"topic", format!("msg-{i}").as_bytes(), Some("alice"));
        }
        assert_eq!(hub.dropped.load(Ordering::Relaxed), u64::from(extra));
        assert!(
            slot_full_metric() >= metric_before + f64::from(extra),
            "busbar_plane_channel_slot_full_total must count signal drops"
        );
        let mut received = 0usize;
        while guard.rx.try_recv().is_ok() {
            received += 1;
        }
        assert_eq!(received, SIGNAL_CHANNEL_CAP);
        // Once drained, the same session continues receiving signals.
        hub.broadcast(b"topic", b"after-drain", Some("alice"));
        let (_, payload) = guard.recv().await.expect("delivered after drain");
        assert_eq!(payload, b"after-drain");
        drop(guard);
        let before = hub.dropped.load(Ordering::Relaxed);
        hub.broadcast(b"topic", b"no-sub", Some("alice"));
        assert_eq!(hub.dropped.load(Ordering::Relaxed), before);
    }

    fn insert_test_entry(
        hub: &ChannelHub,
        key: ChanKey,
        generation: u64,
        watch_count: usize,
    ) -> mpsc::Receiver<ChannelMsg> {
        let (ready_tx, ready_rx) = watch::channel(Some(Ok(Vec::new())));
        let (first_tx, first_rx) = watch::channel(Some(Ok(())));
        let (tx, rx) = mpsc::channel(SLOT_CHANNEL_CAP);
        let mut slots = HashMap::new();
        slots.insert(1, tx);
        hub.entries.lock().expect("lock").insert(
            key,
            ChannelEntry {
                generation,
                framing: p::CH_FRAME_NDJSON,
                serial: false,
                writer: None,
                ready_tx,
                ready_rx,
                first_tx,
                first_rx,
                heard_first: true,
                greet_slot: None,
                next_slot: 1,
                watch_count,
                waiters: 0,
                slots,
                ask_line: VecDeque::new(),
                serial_sem: Arc::new(Semaphore::new(1)),
                child: None,
                dead: None,
            },
        );
        rx
    }

    #[tokio::test]
    async fn bounded_slot_overrun_detaches_and_reaps_entry_when_unwatched() {
        let hub = Arc::new(ChannelHub::default());
        let key: ChanKey = ("up".into(), "k".into(), Some("alice".into()));
        let mut rx = insert_test_entry(&hub, key.clone(), 1, 0);
        let tx = hub
            .entries
            .lock()
            .expect("lock")
            .get(&key)
            .expect("entry")
            .slots
            .get(&1)
            .expect("slot 1")
            .clone();
        for i in 0..SLOT_CHANNEL_CAP {
            hub.deliver_slot(&key, 1, 1, &tx, format!("m-{i}").into_bytes(), false);
        }
        assert!(hub.entries.lock().expect("lock").contains_key(&key));
        // Next frame overflows the bounded slot queue -> detaches slot 1 and reaps the empty entry.
        hub.deliver_slot(&key, 1, 1, &tx, b"overflow".to_vec(), false);
        assert!(
            !hub.entries.lock().expect("lock").contains_key(&key),
            "overrun last slot must detach and remove entry from ChannelHub"
        );
        let mut drained = 0usize;
        while rx.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, SLOT_CHANNEL_CAP);
    }

    #[test]
    fn detach_keeps_watch_held_entry_until_watch_leaves_and_weak_hub_drops() {
        let hub = Arc::new(ChannelHub::default());
        let weak = Arc::downgrade(&hub);
        let key: ChanKey = ("up".into(), "w".into(), None);
        let _rx = insert_test_entry(&hub, key.clone(), 7, 1);
        // Detaching the slot keeps the entry alive while watch_count == 1.
        hub.detach(&key, 7, 1, false);
        assert!(hub.entries.lock().expect("lock").contains_key(&key));
        // Detaching the watcher removes the entry.
        hub.detach(&key, 7, 0, true);
        assert!(!hub.entries.lock().expect("lock").contains_key(&key));
        // Weak reference does not keep ChannelHub alive.
        drop(hub);
        assert!(weak.upgrade().is_none());
    }
}
