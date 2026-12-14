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
    {Arc, Mutex},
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
    tx: mpsc::UnboundedSender<(u32, Vec<u8>)>,
}

/// Instance-local registry of `DETACH`ed sessions awaiting `SIGNAL` or `DX_BROADCAST`.
#[derive(Default)]
pub(crate) struct SignalHub {
    next_id: AtomicU64,
    subs: Mutex<HashMap<Vec<u8>, Vec<SignalSub>>>,
}

impl std::fmt::Debug for SignalHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignalHub(..)")
    }
}

impl SignalHub {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn register(self: &Arc<Self>, key: Vec<u8>, subject: Option<&str>) -> SignalGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::unbounded_channel();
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
            if sent >= p::MAX_FANOUT {
                return true;
            }
            let allowed = match subject_filter {
                Some(want) => sub.subject.as_deref() == want,
                None => true,
            };
            if !allowed {
                return true;
            }
            sent += 1;
            sub.tx.send((piece_flags, payload.to_vec())).is_ok()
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
    rx: mpsc::UnboundedReceiver<(u32, Vec<u8>)>,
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
    writer: Option<std::sync::mpsc::Sender<Vec<u8>>>,
    ready_tx: watch::Sender<Option<Result<Vec<u8>, String>>>,
    ready_rx: watch::Receiver<Option<Result<Vec<u8>, String>>>,
    first_tx: watch::Sender<Option<Result<(), String>>>,
    first_rx: watch::Receiver<Option<Result<(), String>>>,
    heard_first: bool,
    greet_slot: Option<u64>,
    next_slot: u64,
    slots: HashMap<u64, mpsc::UnboundedSender<ChannelMsg>>,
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

impl Drop for ChannelHub {
    fn drop(&mut self) {
        if let Ok(mut map) = self.entries.lock() {
            for (_, entry) in map.drain() {
                drop(entry.writer);
                if let Some(child_arc) = entry.child {
                    if let Ok(mut guard) = child_arc.lock() {
                        if let Some(mut child) = guard.take() {
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                    }
                }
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
    writer: Option<std::sync::mpsc::Sender<Vec<u8>>>,
    serial_sem: Arc<Semaphore>,
    held_permit: Option<OwnedSemaphorePermit>,
    rx: mpsc::UnboundedReceiver<ChannelMsg>,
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
            .send(bytes)
            .map_err(|_| "channel writer closed".to_owned())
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
        if self.slot != 0 {
            self.hub.detach(&self.chan_key, self.generation, self.slot);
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

impl ChannelHub {
    pub(crate) fn new() -> Self {
        Self::default()
    }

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
                attachment: Option<Attachment>,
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
                if watch_only {
                    if entry.heard_first {
                        let (_, rx) = mpsc::unbounded_channel();
                        Action::Attached(Attachment {
                            hub: Arc::clone(self),
                            chan_key: chan_key.clone(),
                            generation: entry.generation,
                            slot: 0,
                            exchange: ask.exchange,
                            greet: false,
                            watch_only: true,
                            framing: entry.framing,
                            serial: entry.serial,
                            ready_tail: Vec::new(),
                            writer: None,
                            serial_sem: Arc::clone(&entry.serial_sem),
                            held_permit: None,
                            rx,
                        })
                    } else {
                        Action::WaitReady {
                            generation: entry.generation,
                            ready_rx: entry.ready_rx.clone(),
                            first_rx: entry.first_rx.clone(),
                        }
                    }
                } else if let Some(Ok(tail)) = entry.ready_rx.borrow().as_ref() {
                    entry.next_slot += 1;
                    let slot = entry.next_slot;
                    let (tx, rx) = mpsc::unbounded_channel();
                    entry.slots.insert(slot, tx);
                    Action::Attached(Attachment {
                        hub: Arc::clone(self),
                        chan_key: chan_key.clone(),
                        generation: entry.generation,
                        slot,
                        exchange: ask.exchange,
                        greet: false,
                        watch_only: false,
                        framing: entry.framing,
                        serial: entry.serial,
                        ready_tail: tail.clone(),
                        writer: entry.writer.clone(),
                        serial_sem: Arc::clone(&entry.serial_sem),
                        held_permit: None,
                        rx,
                    })
                } else {
                    Action::WaitReady {
                        generation: entry.generation,
                        ready_rx: entry.ready_rx.clone(),
                        first_rx: entry.first_rx.clone(),
                    }
                }
            } else {
                let generation = self.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
                let (ready_tx, ready_rx) = watch::channel(None);
                let (first_tx, first_rx) = watch::channel(None);
                let serial_sem = Arc::new(Semaphore::new(1));
                let mut slots = HashMap::new();
                let (greet_slot, next_slot, rx_opt) = if watch_only {
                    (None, 0, None)
                } else {
                    let (tx, rx) = mpsc::unbounded_channel();
                    slots.insert(1, tx);
                    (Some(1), 1, Some(rx))
                };
                map.insert(
                    chan_key.clone(),
                    ChannelEntry {
                        generation,
                        framing: ask.framing,
                        serial,
                        writer: None,
                        ready_tx,
                        ready_rx,
                        first_tx,
                        first_rx: first_rx.clone(),
                        heard_first: false,
                        greet_slot,
                        next_slot,
                        slots,
                        ask_line: VecDeque::new(),
                        serial_sem: Arc::clone(&serial_sem),
                        child: None,
                        dead: None,
                    },
                );
                let attachment = rx_opt.map(|rx| Attachment {
                    hub: Arc::clone(self),
                    chan_key: chan_key.clone(),
                    generation,
                    slot: 1,
                    exchange: ask.exchange,
                    greet: true,
                    watch_only: false,
                    framing: ask.framing,
                    serial,
                    ready_tail: Vec::new(),
                    writer: None,
                    serial_sem,
                    held_permit: None,
                    rx,
                });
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
                        if let Some(mut att) = attachment {
                            att.writer = writer;
                            return Ok(att);
                        }
                        // CH_WATCH opener: wait for first message (bounded).
                        let wait =
                            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                                loop {
                                    if let Some(res) = first_rx.borrow().clone() {
                                        return res;
                                    }
                                    if first_rx.changed().await.is_err() {
                                        return Err(
                                            "channel closed before first message".to_owned()
                                        );
                                    }
                                }
                            })
                            .await
                            .map_err(|_| "channel open timed out".to_owned())?;
                        wait?;
                        let (_, rx) = mpsc::unbounded_channel();
                        Ok(Attachment {
                            hub: Arc::clone(self),
                            chan_key,
                            generation,
                            slot: 0,
                            exchange: ask.exchange,
                            greet: false,
                            watch_only: true,
                            framing: ask.framing,
                            serial,
                            ready_tail: Vec::new(),
                            writer: None,
                            serial_sem: Arc::new(Semaphore::new(1)),
                            held_permit: None,
                            rx,
                        })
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
                if watch_only {
                    let wait = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                        loop {
                            if let Some(res) = first_rx.borrow().clone() {
                                return res;
                            }
                            if first_rx.changed().await.is_err() {
                                return Err("channel closed before first message".to_owned());
                            }
                        }
                    })
                    .await
                    .map_err(|_| "channel open timed out".to_owned())?;
                    wait?;
                    let (_, rx) = mpsc::unbounded_channel();
                    return Ok(Attachment {
                        hub: Arc::clone(self),
                        chan_key,
                        generation,
                        slot: 0,
                        exchange: ask.exchange,
                        greet: false,
                        watch_only: true,
                        framing: ask.framing,
                        serial,
                        ready_tail: Vec::new(),
                        writer: None,
                        serial_sem: Arc::new(Semaphore::new(1)),
                        held_permit: None,
                        rx,
                    });
                }
                let tail = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                    loop {
                        if let Some(res) = ready_rx.borrow().clone() {
                            return res;
                        }
                        if ready_rx.changed().await.is_err() {
                            return Err("channel closed while greeting".to_owned());
                        }
                    }
                })
                .await
                .map_err(|_| "channel greeting timed out".to_owned())??;

                let mut map = self
                    .entries
                    .lock()
                    .map_err(|_| "channel hub poisoned".to_owned())?;
                let Some(entry) = map
                    .get_mut(&chan_key)
                    .filter(|e| e.generation == generation)
                else {
                    return Err("channel died before attachment".to_owned());
                };
                if let Some(why) = &entry.dead {
                    return Err(why.clone());
                }
                entry.next_slot += 1;
                let slot = entry.next_slot;
                let (tx, rx) = mpsc::unbounded_channel();
                entry.slots.insert(slot, tx);
                Ok(Attachment {
                    hub: Arc::clone(self),
                    chan_key,
                    generation,
                    slot,
                    exchange: ask.exchange,
                    greet: false,
                    watch_only: false,
                    framing: entry.framing,
                    serial: entry.serial,
                    ready_tail: tail,
                    writer: entry.writer.clone(),
                    serial_sem: Arc::clone(&entry.serial_sem),
                    held_permit: None,
                    rx,
                })
            }
        }
    }

    fn spawn_stdio(
        self: &Arc<Self>,
        runtime: (Arc<Plane>, Arc<SignalHub>),
        spec: (ChanKey, u64, u32),
        member: &Member,
    ) -> Result<Option<std::sync::mpsc::Sender<Vec<u8>>>, String> {
        let (plane, signals) = runtime;
        let (chan_key, generation, framing) = spec;
        let Some(spec) = member.command.as_ref() else {
            return Err(format!(
                "member `{}` has no configured command",
                member.name
            ));
        };
        let Some(program) = spec.argv.first() else {
            return Err(format!("member `{}` has empty command argv", member.name));
        };
        validate_stdio_command(&member.name, program, spec)?;
        let mut cmd = Command::new(program);
        if spec.argv.len() > 1 {
            cmd.args(&spec.argv[1..]);
        }
        cmd.env_clear();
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
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "stdio child stdin missing".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "stdio child stdout missing".to_owned())?;
        let child_arc = Arc::new(Mutex::new(Some(child)));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        if let Ok(mut map) = self.entries.lock() {
            if let Some(entry) = map
                .get_mut(&chan_key)
                .filter(|e| e.generation == generation)
            {
                entry.writer = Some(tx.clone());
                entry.child = Some(Arc::clone(&child_arc));
            }
        }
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
                if let Ok(mut guard) = child_in.lock() {
                    if let Some(mut c) = guard.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                }
            });
        let hub = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("busbar-ch-out".into())
            .spawn(move || {
                use std::io::Read as _;
                let mut reader = BufReader::new(stdout);
                let mut line = Vec::new();
                loop {
                    line.clear();
                    match (&mut reader)
                        .take((MAX_FRAME_BYTES + 1) as u64)
                        .read_until(b'\n', &mut line)
                    {
                        Ok(0) => {
                            hub.mark_dead(&chan_key, generation, "stdio child closed stdout");
                            break;
                        }
                        Ok(_) => {
                            if line.len() > MAX_FRAME_BYTES && line.last() != Some(&b'\n') {
                                hub.mark_dead(
                                    &chan_key,
                                    generation,
                                    "stdio line exceeded max frame length",
                                );
                                break;
                            }
                            while matches!(line.last(), Some(b'\n' | b'\r')) {
                                line.pop();
                            }
                            if framing == p::CH_FRAME_NDJSON && line.is_empty() {
                                continue;
                            }
                            hub.dispatch_inbound(
                                &plane,
                                &signals,
                                &chan_key,
                                generation,
                                framing,
                                line.clone(),
                            );
                        }
                        Err(e) => {
                            hub.mark_dead(
                                &chan_key,
                                generation,
                                &format!("stdio child read failed: {e}"),
                            );
                            break;
                        }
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
    ) -> Result<Option<std::sync::mpsc::Sender<Vec<u8>>>, String> {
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
            if CORE_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h))
                || minted.iter().any(|(m, _)| m.eq_ignore_ascii_case(name))
            {
                continue;
            }
            full |= head.put_pair(g::PAIR, name, value).is_err();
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
        if matches!(member.scheme.as_str(), "http" | "ws") || member.tls.is_none() {
            let loopback = busbar_plugin_sdk::net::host_is_loopback(&member.host);
            if !member.accepts_plaintext || (in_clear && !loopback) {
                return Err(if in_clear {
                    "plaintext upstream with credential refused"
                } else {
                    "plaintext upstream refused without insecure_transport acceptance"
                }
                .into());
            }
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
            full |= head
                .put_pod(
                    g::H_BODY_LEN,
                    &U64Rec {
                        value: body.len() as u64,
                    },
                )
                .is_err();
        }
        if full {
            return Err("channel request head does not fit".into());
        }
        let head_bytes = head.as_bytes().to_vec();
        let host = member.host.clone();
        let port = member.port;
        let tls = member.tls.clone();
        let reach = if member.private_reach {
            busbar_host::egress::Reach::Private
        } else {
            busbar_host::egress::Reach::Public
        };
        let hub = Arc::clone(self);
        std::thread::Builder::new()
            .name("busbar-ch-sse".into())
            .spawn(move || {
                let _ = complete(async move {
                    let mut up = match Upstream::dial_judged(
                        &transport,
                        &host,
                        port,
                        tls.as_ref(),
                        reach,
                        None,
                    )
                    .await
                    {
                        Ok(up) => up,
                        Err(e) => {
                            hub.mark_dead(
                                &chan_key,
                                generation,
                                &format!("channel dial failed: {e}"),
                            );
                            return;
                        }
                    };
                    if let Err(e) = up.send(&head_bytes, &body).await {
                        hub.mark_dead(&chan_key, generation, &format!("channel send failed: {e}"));
                        return;
                    }
                    let mut framer = SseFramer::default();
                    let mut ndjson_buf = Vec::new();
                    let mut status = 0u32;
                    let mut ended = false;
                    let mut failed_msg: Option<String> = None;
                    loop {
                        let mut delivered: Vec<Vec<u8>> = Vec::new();
                        let more = up
                            .read(&mut |ev: Event<'_>| match ev {
                                Event::Head { end, head, .. } => {
                                    status = head
                                        .flatten()
                                        .find(|r| r.tag == g::H_STATUS)
                                        .and_then(|r| r.pod::<U32Rec>().ok())
                                        .map_or(0, |s| s.value);
                                    if !(200..300).contains(&status) {
                                        failed_msg = Some(format!(
                                            "channel upstream answered status {status}"
                                        ));
                                    }
                                    if end {
                                        ended = true;
                                    }
                                }
                                Event::Body { bytes, .. } if !bytes.is_empty() => {
                                    if framing == p::CH_FRAME_SSE {
                                        if let Err(msg) = framer.push(bytes, &mut delivered) {
                                            failed_msg = Some(msg.to_owned());
                                            ended = true;
                                        }
                                    } else if framing == p::CH_FRAME_NDJSON {
                                        if ndjson_buf.len().saturating_add(bytes.len())
                                            > MAX_FRAME_BYTES
                                        {
                                            ndjson_buf.clear();
                                            failed_msg = Some(
                                                "channel ndjson line exceeded max frame length"
                                                    .to_owned(),
                                            );
                                            ended = true;
                                        } else {
                                            ndjson_buf.extend_from_slice(bytes);
                                            while let Some(pos) =
                                                ndjson_buf.iter().position(|&b| b == b'\n')
                                            {
                                                let mut line: Vec<u8> =
                                                    ndjson_buf.drain(..=pos).collect();
                                                while matches!(line.last(), Some(b'\n' | b'\r')) {
                                                    line.pop();
                                                }
                                                if !line.is_empty() {
                                                    delivered.push(line);
                                                }
                                            }
                                        }
                                    } else {
                                        delivered.push(bytes.to_vec());
                                    }
                                }
                                Event::End(_) | Event::Reset(_) => {
                                    ended = true;
                                }
                                _ => {}
                            })
                            .await;
                        for msg in delivered {
                            hub.dispatch_inbound(
                                &plane, &signals, &chan_key, generation, framing, msg,
                            );
                        }
                        if let Some(why) = failed_msg.take() {
                            hub.mark_dead(&chan_key, generation, &why);
                            return;
                        }
                        match more {
                            Ok(true) if !ended => continue,
                            Ok(_) => {
                                hub.mark_dead(&chan_key, generation, "channel stream ended");
                                return;
                            }
                            Err(e) => {
                                hub.mark_dead(
                                    &chan_key,
                                    generation,
                                    &format!("channel read failed: {e}"),
                                );
                                return;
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
                .and_then(|gs| entry.slots.get(&gs).cloned())
        };
        if let Some(tx) = greet_tx {
            let _ = tx.send(ChannelMsg::Message {
                bytes: msg,
                final_ask: false,
            });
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
                let _ = tx.send(ChannelMsg::Message {
                    bytes: msg,
                    final_ask,
                });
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
                    .and_then(|s| entry.slots.get(s).cloned());
                (first, entry.writer.clone())
            };
            if let Some(tx) = tx {
                let _ = tx.send(ChannelMsg::Message {
                    bytes: msg,
                    final_ask: false,
                });
            } else if let Some(writer) = fallback_writer.filter(|_| !tail.is_empty()) {
                let _ = writer.send(frame_outbound(framing, &tail));
            }
        } else if flags & p::DX_BROADCAST != 0 && !tail.is_empty() {
            signals.broadcast(&tail, &msg, chan_key.2.as_deref());
        }
    }

    fn mark_ready(&self, chan_key: &ChanKey, generation: u64, tail: Vec<u8>) {
        if let Ok(mut map) = self.entries.lock() {
            if let Some(entry) = map.get_mut(chan_key).filter(|e| e.generation == generation) {
                entry.greet_slot = None;
                let _ = entry.ready_tx.send(Some(Ok(tail)));
            }
        }
    }

    fn push_ask(&self, chan_key: &ChanKey, generation: u64, slot: u64) {
        if let Ok(mut map) = self.entries.lock() {
            if let Some(entry) = map.get_mut(chan_key).filter(|e| e.generation == generation) {
                entry.ask_line.push_back(slot);
            }
        }
    }

    fn detach(&self, chan_key: &ChanKey, generation: u64, slot: u64) {
        if let Ok(mut map) = self.entries.lock() {
            if let Some(entry) = map.get_mut(chan_key).filter(|e| e.generation == generation) {
                entry.slots.remove(&slot);
                entry.ask_line.retain(|&s| s != slot);
                if entry.greet_slot == Some(slot) {
                    entry.greet_slot = None;
                    let _ = entry.ready_tx.send(Some(Err(
                        "greeting session ended before CH_READY".to_owned(),
                    )));
                    entry.dead = Some("greeting session ended before CH_READY".to_owned());
                }
            }
        }
    }

    fn mark_dead(&self, chan_key: &ChanKey, generation: u64, why: &str) {
        let mut child_to_kill: Option<Arc<Mutex<Option<Child>>>> = None;
        if let Ok(mut map) = self.entries.lock() {
            if let Some(entry) = map.get_mut(chan_key).filter(|e| e.generation == generation) {
                if entry.dead.is_some() {
                    return;
                }
                entry.dead = Some(why.to_owned());
                entry.writer = None;
                let _ = entry.ready_tx.send(Some(Err(why.to_owned())));
                let _ = entry.first_tx.send(Some(Err(why.to_owned())));
                for (_, tx) in entry.slots.drain() {
                    let _ = tx.send(ChannelMsg::Died(why.to_owned()));
                }
                child_to_kill = entry.child.take();
            }
        }
        if let Some(child_arc) = child_to_kill {
            if let Ok(mut guard) = child_arc.lock() {
                if let Some(mut c) = guard.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }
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
    fn push(&mut self, bytes: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), &'static str> {
        if self.buf.len().saturating_add(bytes.len()) > MAX_FRAME_BYTES {
            self.buf.clear();
            self.data.clear();
            self.data_bytes = 0;
            return Err("channel sse line exceeded max frame length");
        }
        self.buf.extend_from_slice(bytes);
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut raw: Vec<u8> = self.buf.drain(..=pos).collect();
            if raw.last() == Some(&b'\n') {
                raw.pop();
            }
            if raw.last() == Some(&b'\r') {
                raw.pop();
            }
            let text = String::from_utf8_lossy(&raw);
            let mut line = text.as_ref();
            if !self.saw_first {
                self.saw_first = true;
                if let Some(stripped) = line.strip_prefix('\u{FEFF}') {
                    line = stripped;
                }
            }
            if line.is_empty() {
                self.flush_event(out);
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, val) = match line.split_once(':') {
                Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                None => (line, ""),
            };
            match field {
                "event" => self.event = Some(val.to_owned()),
                "data" => {
                    let next = self.data_bytes.saturating_add(val.len()).saturating_add(1);
                    if next > MAX_FRAME_BYTES || self.data.len() >= 65_536 {
                        self.buf.clear();
                        self.data.clear();
                        self.data_bytes = 0;
                        return Err("channel sse event exceeded max frame length");
                    }
                    self.data_bytes = next;
                    self.data.push(val.to_owned());
                }
                _ => {}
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
            None | Some("" | "message") => {
                out.push(data.join("\n").into_bytes());
            }
            Some(name) => {
                let mut formatted = format!("event: {name}\n");
                for line in &data {
                    formatted.push_str("data: ");
                    formatted.push_str(line);
                    formatted.push('\n');
                }
                if formatted.ends_with('\n') {
                    formatted.pop();
                }
                out.push(formatted.into_bytes());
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
    if program.trim().is_empty() || program.chars().any(char::is_control) {
        return Err(format!(
            "member `{member}` has invalid stdio command program"
        ));
    }
    if spec.argv.iter().any(|a| a.chars().any(char::is_control)) {
        return Err(format!(
            "member `{member}` command argv contains control character"
        ));
    }
    if let Some(cwd) = &spec.cwd {
        if cwd.is_empty() || cwd.chars().any(char::is_control) {
            return Err(format!("member `{member}` command cwd is invalid"));
        }
    }
    for (k, v) in &spec.env {
        if k.is_empty() || k.contains('=') || k.chars().any(char::is_control) || v.contains('\0') {
            return Err(format!("member `{member}` command env entry is invalid"));
        }
    }
    Ok(())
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
}
