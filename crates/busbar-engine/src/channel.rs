// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Long-lived plane channels (`CHANNEL`, `CH_READY`, `DEMUX`, `EX_MSG`; both `CARRIER_STDIO` child
//! processes and `CARRIER_DEFAULT` held HTTP/SSE streams) and instance-local session signaling
//! (`DETACH`, `SIGNAL`, `DX_BROADCAST`).

use std::collections::{HashMap, VecDeque};
use std::io::Write as _;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use busbar_host::carriers::{complete, Upstream};
use busbar_host::kinds::{Event, Plane, Transport};
use busbar_plugin_sdk::host_side::codec::plane::answer::Call;
use busbar_plugin_sdk::host_side::codec::plane::encode_chan_attach;
use busbar_plugin_sdk::host_side::codec::plane::out::PlaneOut;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, U32Rec, U64Rec, Writer as _};
use busbar_plugin_sdk::secure::SecureVec;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};

use crate::exchange::{has_field, is_withheld, join_prefix, note_dial, walk};
use crate::{pipeline::warn, snapshot::Member};

type ChanKey = (String, String, Option<String>);
type MintedLines<'a> = &'a [(Box<str>, SecureVec)];

const CORE_HEADERS: [&str; 3] = ["accept-encoding", "content-length", "transfer-encoding"];
const SIGNAL_CHANNEL_CAP: usize = 64;
const SLOT_CHANNEL_CAP: usize = 64;
/// The unread bytes past which a session's queue is full, whatever room it has left.
const UNREAD_BYTES_CAP: usize = 64 * 1024 * 1024;
/// The longest an ask waits for its turn on a `CH_SERIAL` channel.
const SERIAL_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_CHANNEL_ENTRIES: usize = 1024;
const GREETER_LEFT: &str = "greeting session ended before CH_READY";

#[derive(Clone, Debug)]
pub(crate) struct ChannelAsk {
    pub(crate) exchange: u32,
    pub(crate) carrier: u32,
    pub(crate) flags: u32,
    pub(crate) framing: u32,
    pub(crate) key: String,
    pub(crate) head: SecureVec,
}

#[derive(Clone, Debug)]
pub(crate) struct ExMsgAsk {
    pub(crate) exchange: u32,
    pub(crate) flags: u32,
    pub(crate) bytes: SecureVec,
}

#[derive(Debug)]
pub(crate) enum ChannelMsg {
    Message { bytes: SecureVec },
    Died(String),
}

struct SignalSub {
    id: u64,
    /// The bytes queued on `tx` and not read yet.
    unread: Arc<AtomicUsize>,
    subject: Option<String>,
    tx: mpsc::Sender<(u32, Arc<SecureVec>)>,
}

/// Instance-local registry of `DETACH`ed sessions awaiting `SIGNAL` or `DX_BROADCAST`.
#[derive(Default)]
pub(crate) struct SignalHub {
    next_id: AtomicU64,
    dropped: AtomicU64,
    subs: Mutex<HashMap<Vec<u8>, Vec<SignalSub>>>,
}

crate::opaque_debug!(SignalHub => "SignalHub(..)");

impl SignalHub {
    #[cfg(test)]
    pub(crate) fn register(self: &Arc<Self>, key: Vec<u8>, subject: Option<&str>) -> SignalGuard {
        self.register_all(vec![key], subject)
    }

    impl_one! {
        /// Registers one session under each of `keys`, on one receiver.
        pub(crate) fn register_all( self: &Arc<Self>, keys: Vec<Vec<u8>>, subject: Option<&str>, ) -> SignalGuard { let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1; let (tx, rx) = mpsc::channel(SIGNAL_CHANNEL_CAP * keys.len().clamp(1, 16)); let mut guard = SignalGuard { hub: Arc::clone(self), unread: Arc::default(), keys: Vec::new(), id, subject: subject.map(str::to_owned), tx, rx, }; guard.add(keys); guard }
    }

    impl_one! {
        #[cfg(any(test, feature = "dtls"))] pub(crate) fn signal(&self, flags: u32, key: &[u8], caller_subject: Option<&str>) { self.signal_from(flags, key, (caller_subject, 0)); }
        /// Signals the sessions under `key` (`LK_CALLER`: the caller's alone), skipping the registration `from` names (0: none).
        pub(crate) fn signal_from(&self, flags: u32, key: &[u8], (caller_subject, from): (Option<&str>, u64)) { self.deliver(key, (p::P_SIGNAL, key), (flags & p::LK_CALLER != 0).then_some(caller_subject), from); }
        // A per-caller channel opened with no subject is keyed `""`: its sessions registered none.
        pub(crate) fn broadcast(&self, key: &[u8], msg: &[u8], per_caller: Option<&str>) { self.deliver(key, (p::P_SIGNAL | p::P_TEXT, msg), per_caller.map(|s| (!s.is_empty()).then_some(s)), 0); }
    }

    impl_one! {
        fn deliver( &self, key: &[u8], (piece_flags, payload): (u32, &[u8]), subject_filter: Option<Option<&str>>, from: u64, ) { let Ok(mut map) = self.subs.lock() else { return; }; let Some(list) = map.get_mut(key) else { return; }; let (mut sent, payload) = (0u32, Arc::new(SecureVec::from(payload))); list.retain(|sub| { if sent >= p::MAX_FANOUT || sub.id == from || subject_filter.is_some_and(|w| sub.subject.as_deref() != w) { return true; } sent += 1; match put(&sub.tx, &sub.unread, payload.len(), (piece_flags, Arc::clone(&payload))) { Ok(()) => true, Err(mpsc::error::TrySendError::Full(_)) => { self.dropped.fetch_add(1, Ordering::Relaxed); crate::metrics::count("busbar_plane_channel_slot_full_total", &[], 1); true } Err(mpsc::error::TrySendError::Closed(_)) => false, } }); if list.is_empty() { map.remove(key); } }
    }

    impl_one! { fn unregister(&self, key: &[u8], id: u64) { if let Ok(mut map) = self.subs.lock() { if let Some(list) = map.get_mut(key) { list.retain(|sub| sub.id != id); if list.is_empty() { map.remove(key); } } } } }
}

/// Active `DETACH` registration, under every key the session stated; unregisters automatically on drop.
pub(crate) struct SignalGuard {
    unread: Arc<AtomicUsize>,
    hub: Arc<SignalHub>,
    keys: Vec<Vec<u8>>,
    id: u64,
    subject: Option<String>,
    tx: mpsc::Sender<(u32, Arc<SecureVec>)>,
    rx: mpsc::Receiver<(u32, Arc<SecureVec>)>,
}

impl SignalGuard {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// Registers the session under each of `keys` it is not under yet.
    pub(crate) fn add(&mut self, keys: Vec<Vec<u8>>) {
        for key in keys {
            if self.keys.contains(&key) {
                continue;
            }
            if let Ok(mut map) = self.hub.subs.lock() {
                map.entry(key.clone()).or_default().push(SignalSub {
                    id: self.id,
                    subject: self.subject.clone(),
                    unread: Arc::clone(&self.unread),
                    tx: self.tx.clone(),
                });
            }
            self.keys.push(key);
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<(u32, Arc<SecureVec>)> {
        let piece = self.rx.recv().await;
        let read = piece.as_ref().map_or(0, |(_, bytes)| bytes.len());
        self.unread.fetch_sub(read, Ordering::Relaxed);
        piece
    }
}

impl Drop for SignalGuard {
    impl_one! { fn drop(&mut self) { for key in &self.keys { self.hub.unregister(key, self.id); } } }
}

struct ChannelEntry {
    generation: u64,
    framing: u32,
    serial: bool,
    writer: Option<std::sync::mpsc::SyncSender<SecureVec>>,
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
    /// Each slot's turn on a serial channel, while its attachment lives.
    turns: HashMap<u64, HeldPermit>,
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

crate::opaque_debug!(ChannelHub => "ChannelHub(..)");

impl_one! { fn kill_child(child_arc: Option<Arc<Mutex<Option<Child>>>>) { if let Some(mut c) = child_arc.and_then(|a| a.lock().ok()?.take()) { let _ = c.kill(); let _ = c.wait(); } } }

impl Drop for ChannelHub {
    impl_one! { fn drop(&mut self) { if let Ok(mut map) = self.entries.lock() { for (_, entry) in map.drain() { drop(entry.writer); kill_child(entry.child); } } } }
}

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
    writer: Option<std::sync::mpsc::SyncSender<SecureVec>>,
    serial_sem: Arc<Semaphore>,
    held_permit: HeldPermit,
    rx: mpsc::Receiver<ChannelMsg>,
}

/// The turn a slot's ask holds on a `CH_SERIAL` channel, given back as its final reply is queued: a session that never reads
/// the reply keeps no other waiting. Beside it, the bytes queued to the slot and not read yet.
type HeldPermit = Arc<(Mutex<Option<OwnedSemaphorePermit>>, AtomicUsize)>;

impl Attachment {
    impl_one! {
        pub(crate) fn exchange(&self) -> u32 { self.exchange }
        pub(crate) fn is_watch(&self) -> bool { self.watch_only }
        /// Gives up its writer and its slot, saying `why` once: what it already received is still read, then its receive ends.
        pub(crate) fn fall_out(&mut self, why: &str) { if !self.rx.is_closed() { warn(&format!("a channel did not take a message: {why}")); } self.writer = None; self.hub.detach(&self.chan_key, self.generation, self.slot, false); }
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

    impl_one! {
        pub(crate) async fn send(&mut self, flags: u32, payload: &[u8]) -> Result<(), String> { if self.watch_only { return Err("CH_WATCH attachment may not write to channel".into()); }; if flags & (p::MSG_FLUSH | p::MSG_PACED) != 0 { return Err("MSG_FLUSH and MSG_PACED ride only a rendezvous media stream".into()); } let Some(writer) = &self.writer else { return Err("channel has no writer (held HTTP channels are receive-only)".into()); }; let is_ask = flags & p::MSG_ASK != 0; if is_ask && self.serial && crate::lock_of(&self.held_permit.0).is_none() { let turn = Arc::clone(&self.serial_sem).acquire_owned(); let permit = tokio::time::timeout(SERIAL_WAIT, turn).await.map_err(|_| "the serial channel stayed busy with another ask".to_owned())?.map_err(|_| "channel closed".to_owned())?; *crate::lock_of(&self.held_permit.0) = Some(permit); }; let placed = is_ask && self.hub.push_ask(&self.chan_key, self.generation, self.slot); let sent = writer.try_send(frame_outbound(self.framing, payload)); if sent.is_err() && placed { self.hub.with_entry(&self.chan_key, self.generation, |e| { if let Some(at) = e.ask_line.iter().rposition(|&s| s == self.slot) { e.ask_line.remove(at); } }); } sent.map_err(|_| "channel writer full or closed".to_owned()) }
    }

    impl_one! {
        pub(crate) async fn recv(&mut self) -> Option<ChannelMsg> { let msg = self.rx.recv().await; if let Some(ChannelMsg::Message { bytes }) = &msg { self.held_permit.1.fetch_sub(bytes.len(), Ordering::Relaxed); } msg }
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        *crate::lock_of(&self.held_permit.0) = None;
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

impl_one! {
    /// A channel whose opener still waits for its credential: marked dead if the opener leaves meanwhile, as nobody else would dial it.
    /// Who waits on it is told the opener left and opens the channel anew.
    struct Opening<'a>(Option<&'a Arc<ChannelHub>>, &'a ChanKey, u64);
    impl Drop for Opening<'_> { fn drop(&mut self) { if let Some(hub) = self.0 { hub.mark_dead(self.1, self.2, GREETER_LEFT); } } }
    /// Reads into `held` until it starts with a whole line, and returns that line's length with its line feed. More than `MAX_FRAME_BYTES`
    /// of an unfinished line, or what is left at the end of the stream (0: nothing), comes back as it is.
    fn read_line(from: &mut impl std::io::Read, held: &mut SecureVec) -> std::io::Result<usize> { let mut seen = 0; loop { if let Some(at) = held[seen..].iter().position(|&b| b == b'\n') { return Ok(seen + at + 1); } seen = held.len(); if seen > MAX_FRAME_BYTES { return Ok(seen); } let read = held.read_into(8192, busbar_plugin_sdk::secure::Tail::Trusted, |lent| from.read(lent)); match read.map_err(|_| std::io::ErrorKind::OutOfMemory)? { Ok(0) => return Ok(seen), Err(e) if e.kind() != std::io::ErrorKind::Interrupted => return Err(e), _ => {} } } }
    // One NDJSON message is one line: raw line breaks between JSON tokens are whitespace, so they become spaces.
    fn frame_outbound(framing: u32, payload: &[u8]) -> SecureVec { if framing != p::CH_FRAME_NDJSON { return payload.into(); } let flat = payload.trim_ascii_end().iter().map(|&b| if matches!(b, b'\n' | b'\r') { b' ' } else { b }); flat.chain(*b"\n").collect::<Vec<u8>>().into() }
    fn thread(name: &str, run: impl FnOnce() + Send + 'static) -> Result<(), String> { std::thread::Builder::new().name(name.into()).spawn(run).map(drop).map_err(|e| format!("failed to spawn channel thread: {e}")) }
    /// Queues `msg`, `len` bytes long, for a session; full too once `UNREAD_BYTES_CAP` wait there `unread`.
    fn put<T>(tx: &mpsc::Sender<T>, unread: &AtomicUsize, len: usize, msg: T) -> Result<(), mpsc::error::TrySendError<T>> { let sent = if unread.fetch_add(len, Ordering::Relaxed) >= UNREAD_BYTES_CAP { Err(mpsc::error::TrySendError::Full(msg)) } else { tx.try_send(msg) }; if sent.is_err() { unread.fetch_sub(len, Ordering::Relaxed); } sent }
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
    first: bool,
) -> Result<T, String> {
    let (secs, closed, timed_out) = if first {
        (
            10,
            "channel closed before first message",
            "channel open timed out",
        )
    } else {
        (
            15,
            "channel closed while greeting",
            "channel greeting timed out",
        )
    };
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
    ndjson: NdjsonFramer,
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
            Event::SlabHead { end, slab, .. } => {
                let status = u32::from(slab.header().status);
                if !(200..300).contains(&status) {
                    self.failed_msg = Some(format!("channel upstream answered status {status}"));
                }
                self.ended |= end;
            }
            // The body of a refused stream is an error page, never messages.
            Event::Body { bytes, .. } if !bytes.is_empty() && self.failed_msg.is_none() => {
                let res = match self.framing {
                    p::CH_FRAME_SSE => self.framer.push(bytes, delivered),
                    p::CH_FRAME_NDJSON => self.ndjson.push(bytes, delivered),
                    _ => {
                        delivered.push(bytes.to_vec());
                        Ok(())
                    }
                };
                if let Err(msg) = res {
                    (self.failed_msg, self.ended) = (Some(msg.to_owned()), true);
                }
            }
            // A body that ended whole may leave its last line unterminated; one cut short leaves only a fragment.
            Event::End(_) if self.framing == p::CH_FRAME_NDJSON && self.failed_msg.is_none() => {
                self.ended = true;
                let _ = self.ndjson.push(b"\n", delivered);
            }
            Event::End(_) | Event::Reset(_, _) => self.ended = true,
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
        let held_permit = HeldPermit::default();
        let (slot, rx) = if watch_only {
            entry.watch_count += 1;
            (0, mpsc::channel(1).1)
        } else {
            entry.next_slot += 1;
            let slot = entry.next_slot;
            let (tx, rx) = mpsc::channel(SLOT_CHANNEL_CAP);
            entry.slots.insert(slot, tx);
            entry.turns.insert(slot, Arc::clone(&held_permit));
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
            held_permit,
            rx,
        }
    }
}

impl ChannelHub {
    /// One try of [`Self::attach`].
    async fn attach_once(
        self: &Arc<Self>,
        runtime: (Arc<Plane>, Arc<Transport>, Arc<SignalHub>),
        member: &Member,
        minted: &[(Box<str>, SecureVec)],
        subject: Option<&str>,
        ask: &ChannelAsk,
    ) -> Result<Attachment, String> {
        let (plane, transport, signals) = runtime;
        let watch_only = ask.flags & p::CH_WATCH != 0;
        let per_caller =
            (ask.flags & p::CH_PER_CALLER != 0).then(|| subject.unwrap_or_default().to_owned());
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
                sent: std::sync::mpsc::Receiver<SecureVec>,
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
                let ready = entry.ready_rx.borrow().clone();
                let now = match ready {
                    _ if watch_only => entry.heard_first.then(|| ((true, false), Vec::new())),
                    Some(Ok(tail)) => Some(((false, false), tail)),
                    // A CH_WATCH opened the channel: its first normal attacher greets.
                    _ if entry.greet_slot.is_none() => Some(((false, true), Vec::new())),
                    _ => None,
                };
                if let Some((mode, tail)) = now {
                    Action::Attached(Attachment::from_entry(
                        self,
                        chan_key.clone(),
                        entry,
                        ask.exchange,
                        mode,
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
                // The queue is there before the child is, so whoever attaches meanwhile can write.
                let (tx, sent) = std::sync::mpsc::sync_channel(SLOT_CHANNEL_CAP);
                let mut entry = ChannelEntry {
                    generation,
                    framing: ask.framing,
                    serial,
                    writer: (ask.carrier == p::CARRIER_STDIO).then_some(tx),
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
                    turns: HashMap::new(),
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
                    sent,
                }
            }
        };

        match action {
            Action::Attached(att) => Ok(att),
            Action::Spawn {
                generation,
                attachment,
                mut first_rx,
                sent,
            } => {
                let spawned = if ask.carrier == p::CARRIER_STDIO {
                    self.spawn_stdio(
                        (Arc::clone(&plane), Arc::clone(&signals), sent),
                        (chan_key.clone(), generation, ask.framing),
                        member,
                    )
                } else {
                    let leased: Vec<(Box<str>, SecureVec)>;
                    let effective_minted = if minted.is_empty() {
                        if let Some(lease) = &member.bearer_lease {
                            let mut opening = Opening(Some(self), &chan_key, generation);
                            match lease.resolve_async(&member.name).await {
                                crate::snapshot::Lease::Value(val) => {
                                    opening.0 = None;
                                    leased = vec![(
                                        Box::<str>::from("authorization"),
                                        SecureVec::from(val.0.as_bytes()),
                                    )];
                                    leased.as_slice()
                                }
                                crate::snapshot::Lease::Revoked => {
                                    let why = "upstream credential unavailable";
                                    self.mark_dead(&chan_key, generation, why);
                                    return Err(why.to_owned());
                                }
                            }
                        } else {
                            minted
                        }
                    } else {
                        minted
                    };
                    self.spawn_http(
                        (
                            Arc::clone(&plane),
                            Arc::clone(&transport),
                            Arc::clone(&signals),
                        ),
                        (chan_key.clone(), generation, ask.framing),
                        (member, effective_minted, &ask.head),
                    )
                };
                match spawned {
                    Ok(()) => {
                        // CH_WATCH opener: wait for first message (bounded); Drop cleans up on error/cancel.
                        if attachment.watch_only {
                            wait_watch(&mut first_rx, true).await?;
                        }
                        Ok(attachment)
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
                    wait_watch(&mut first_rx, true).await?;
                    Vec::new()
                } else {
                    wait_watch(&mut ready_rx, false).await?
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
        runtime: (
            Arc<Plane>,
            Arc<SignalHub>,
            std::sync::mpsc::Receiver<SecureVec>,
        ),
        spec: (ChanKey, u64, u32),
        member: &Member,
    ) -> Result<(), String> {
        let (plane, signals, rx) = runtime;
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
        self.with_entry(&chan_key, generation, |entry| {
            entry.child = Some(Arc::clone(&child_arc));
        });
        let child_in = Arc::clone(&child_arc);
        thread("busbar-ch-in", move || {
            while let Ok(bytes) = rx.recv() {
                if stdin.write_all(&bytes).is_err() || stdin.flush().is_err() {
                    break;
                }
            }
            drop(stdin);
            kill_child(Some(child_in));
        })?;
        let hub: Weak<ChannelHub> = Arc::downgrade(self);
        let child_out = Arc::clone(&child_arc);
        thread("busbar-ch-out", move || {
            let dead = |why: &str| {
                if let Some(h) = hub.upgrade() {
                    h.mark_dead(&chan_key, generation, why);
                }
            };
            let (mut stdout, mut held, mut used) = (stdout, SecureVec::new(), 0);
            loop {
                held.consume(used);
                match read_line(&mut stdout, &mut held) {
                    Ok(0) => return dead("stdio child closed stdout"),
                    Ok(n) => {
                        used = n;
                        let mut line = &held[..n];
                        if n > MAX_FRAME_BYTES + usize::from(line.ends_with(b"\n")) {
                            dead("stdio line exceeded max frame length");
                            kill_child(Some(child_out));
                            return;
                        }
                        while let [rest @ .., b'\n' | b'\r'] = line {
                            line = rest;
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
                            line.into(),
                        );
                    }
                    Err(e) => return dead(&format!("stdio child read failed: {e}")),
                }
            }
        })?;
        Ok(())
    }

    fn spawn_http(
        self: &Arc<Self>,
        runtime: (Arc<Plane>, Arc<Transport>, Arc<SignalHub>),
        spec: (ChanKey, u64, u32),
        req: (&Member, MintedLines<'_>, &[u8]),
    ) -> Result<(), String> {
        let (plane, transport, signals) = runtime;
        let (chan_key, generation, framing) = spec;
        let (member, minted, head_raw) = req;
        let mut method = String::from("GET");
        let mut path = String::from("/");
        let mut headers: Vec<(String, SecureVec)> = Vec::new();
        let mut body = SecureVec::new();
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
                        headers.push((n.to_owned(), v.into()));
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
        // The operator's credential replaces any `authorization` the plane wrote; two never travel together.
        let cred = member.credential.as_ref().filter(|_| minted.is_empty());
        for (name, value) in &headers {
            if !CORE_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h))
                && !minted.iter().any(|(m, _)| m.eq_ignore_ascii_case(name))
                && !(cred.is_some() && name.eq_ignore_ascii_case("authorization"))
            {
                full |= head.put_pair(g::PAIR, name, value).is_err();
            }
        }
        full |= head
            .put_pair(g::PAIR, "accept-encoding", b"identity")
            .is_err();
        // Never send credentials in cleartext over http://, ws://, or non-TLS without acceptance.
        let is_cred = |(n, v): (&str, &[u8])| !v.is_empty() && is_withheld(n, &[]);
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
        if let Some(cred) = cred {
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
            SecureVec::from(head.as_bytes()),
            member.host.clone(),
            member.port,
            member.tls.clone(),
        );
        let reach = member.egress_reach();
        let lane = member.name.clone();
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
                let left = (hub.clone(), chan_key.clone());
                let ran = complete(async move {
                    let dead = |why: &str| {
                        if let Some(h) = hub.upgrade() {
                            h.mark_dead(&chan_key, generation, why);
                        }
                    };
                    if hub.upgrade().is_none() {
                        return;
                    }
                    let setup = async {
                        let tls = tls.as_ref();
                        let dial = Upstream::dial_judged(&transport, &host, port, tls, reach, None);
                        let dialed = dial.await;
                        let mut up = dialed.map_err(|e| note_dial(None, &lane, &e).2.to_owned())?;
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
                        for msg in delivered.into_iter().map(SecureVec::from) {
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
                if let (Err(_), Some(h)) = (ran, left.0.upgrade()) {
                    h.mark_dead(&left.1, generation, "the channel's runtime did not start");
                }
            })
            .map_err(|e| format!("failed to spawn channel thread: {e}"))?;
        Ok(())
    }

    fn dispatch_inbound(
        &self,
        plane: &Plane,
        signals: &SignalHub,
        chan_key: &ChanKey,
        generation: u64,
        framing: u32,
        msg: SecureVec,
    ) {
        let Some(greet_tx) = self.with_entry(chan_key, generation, |entry| {
            if !entry.heard_first {
                entry.heard_first = true;
                let _ = entry.first_tx.send(Some(Ok(())));
            }
            entry
                .greet_slot
                .and_then(|gs| entry.slots.get(&gs).cloned().map(|tx| (gs, tx)))
        }) else {
            return;
        };
        if let Some((gs, tx)) = greet_tx {
            self.deliver_slot(chan_key, generation, gs, &tx, msg, false);
            return;
        }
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
            let tx = self.with_entry(chan_key, generation, |entry| {
                if let Some(pos) = final_ask
                    .then(|| entry.ask_line.iter().position(|&s| s == slot))
                    .flatten()
                {
                    // A serial child answers in turn: what was asked before this answer is over too.
                    let from = if entry.serial { 0 } else { pos };
                    entry.ask_line.drain(from..=pos);
                }
                entry.slots.get(&slot).cloned()
            });
            if let Some(tx) = tx.flatten() {
                self.deliver_slot(chan_key, generation, slot, &tx, msg, final_ask);
            }
        } else if flags & p::DX_OUTSTANDING != 0 {
            let Some((tx, fallback_writer)) = self.with_entry(chan_key, generation, |entry| {
                let first = entry
                    .ask_line
                    .front()
                    .copied()
                    .and_then(|s| entry.slots.get(&s).cloned().map(|tx| (s, tx)));
                (first, entry.writer.clone())
            }) else {
                return;
            };
            if let Some((s, tx)) = tx {
                self.deliver_slot(chan_key, generation, s, &tx, msg, false);
            } else if let Some(writer) = fallback_writer.filter(|_| !tail.is_empty()) {
                if writer.try_send(frame_outbound(framing, &tail)).is_err() {
                    self.mark_dead(chan_key, generation, "channel writer full or closed");
                }
            } else {
                crate::metrics::count("busbar_plane_channel_unattributed_total", &[], 1);
            }
        } else if flags & p::DX_BROADCAST != 0 && !tail.is_empty() {
            signals.broadcast(&tail, &msg, chan_key.2.as_deref());
        }
    }

    impl_one! {
        fn deliver_slot( &self, chan_key: &ChanKey, generation: u64, slot: u64, tx: &mpsc::Sender<ChannelMsg>, bytes: impl Into<SecureVec>, final_ask: bool, ) { let bytes: SecureVec = bytes.into(); let turn = self.with_entry(chan_key, generation, |e| e.turns.get(&slot).cloned()).flatten().unwrap_or_default(); if final_ask { *crate::lock_of(&turn.0) = None; }; if let Err(err) = put(tx, &turn.1, bytes.len(), ChannelMsg::Message { bytes }) { if matches!(err, mpsc::error::TrySendError::Full(_)) { crate::metrics::count("busbar_plane_channel_slot_full_total", &[], 1); } self.detach(chan_key, generation, slot, false); } }
    }

    fn with_entry<R>(
        &self,
        chan_key: &ChanKey,
        generation: u64,
        f: impl FnOnce(&mut ChannelEntry) -> R,
    ) -> Option<R> {
        let mut map = self.entries.lock().ok()?;
        map.get_mut(chan_key)
            .filter(|e| e.generation == generation)
            .map(f)
    }

    impl_one! {
        /// Attaches a session exchange to the shared channel for `(member.upstream, ask.key, subject?)`; once more, on a new one, when
        /// the session that was greeting the first left.
        pub(crate) async fn attach(self: &Arc<Self>, runtime: (Arc<Plane>, Arc<Transport>, Arc<SignalHub>), member: &Member, minted: MintedLines<'_>, subject: Option<&str>, ask: &ChannelAsk) -> Result<Attachment, String> { match self.attach_once(runtime.clone(), member, minted, subject, ask).await { Err(why) if why == GREETER_LEFT => self.attach_once(runtime, member, minted, subject, ask).await, other => other } }
        // The greeting's replies never went through demux, so its asks give up their places in line here.
        fn mark_ready(&self, chan_key: &ChanKey, generation: u64, tail: Vec<u8>) { self.with_entry(chan_key, generation, |e| { if let Some(slot) = e.greet_slot.take() { e.ask_line.retain(|&s| s != slot); } let _ = e.ready_tx.send(Some(Ok(tail))); }); }
        /// Puts an ask of `slot` in line. On a serial channel the asks of sessions that left stay in it, `SLOT_CHANNEL_CAP` at most: a full
        /// line loses its oldest place, but takes no further one for the session that asked last, so a place ahead of that session stands.
        /// Says whether it took a place.
        fn push_ask(&self, chan_key: &ChanKey, generation: u64, slot: u64) -> bool { self.with_entry(chan_key, generation, |e| { let full = e.serial && e.ask_line.len() >= SLOT_CHANNEL_CAP; if full && e.ask_line.back() == Some(&slot) { return false; }; if full { e.ask_line.pop_front(); } e.ask_line.push_back(slot); true }) == Some(true) }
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

    impl_one! {
        fn release_waiter(&self, chan_key: &ChanKey, generation: u64) { self.reap_if(chan_key, generation, |e| { e.waiters = e.waiters.saturating_sub(1); (e.slots.is_empty() && e.watch_count == 0 && e.waiters == 0).then_some("all channel attachments detached") }); }
    }

    fn detach(&self, chan_key: &ChanKey, generation: u64, slot: u64, watch_only: bool) {
        self.reap_if(chan_key, generation, |e| {
            if watch_only {
                e.watch_count = e.watch_count.saturating_sub(1);
            } else if slot != 0 {
                e.slots.remove(&slot);
                e.turns.remove(&slot);
                // On a serial channel an unanswered ask keeps its place: what the child still raises for it is no other caller's.
                if !e.serial {
                    e.ask_line.retain(|&s| s != slot);
                }
                if e.greet_slot == Some(slot) {
                    e.greet_slot = None;
                    return Some(GREETER_LEFT);
                }
            }
            (e.slots.is_empty() && e.watch_count == 0 && e.waiters == 0)
                .then_some("all channel attachments detached")
        });
    }

    impl_one! { fn mark_dead(&self, chan_key: &ChanKey, generation: u64, why: &str) { self.reap_if(chan_key, generation, |_| Some(why)); } }
}

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Incremental line buffer with `O(n)` `scan_from` tracking shared by NDJSON and SSE framers.
#[derive(Default)]
struct LineBuf {
    buf: SecureVec,
    scan_from: usize,
    // The last bytes ended in a bare CR that ended its line: an LF opening the next ones belongs to it.
    after_cr: bool,
}

impl LineBuf {
    fn clear(&mut self) {
        self.buf.clear();
        self.scan_from = 0;
    }

    fn push_lines(
        &mut self,
        bytes: &[u8],
        bare_cr: bool,
        overflow_err: &'static str,
        mut on_line: impl FnMut(&[u8]) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        if self.buf.len().saturating_add(bytes.len()) > MAX_FRAME_BYTES {
            self.clear();
            return Err(overflow_err);
        }
        let lf = std::mem::take(&mut self.after_cr) && bytes.starts_with(b"\n");
        self.buf.extend_from_slice(&bytes[usize::from(lf)..]);
        let (mut head, mut scan) = (0usize, self.scan_from);
        let ends = |&b: &u8| b == b'\n' || (bare_cr && b == b'\r');
        while let Some(rel) = self.buf[scan..].iter().position(ends) {
            let pos = scan + rel;
            let end = if pos > head && self.buf[pos - 1] == b'\r' {
                pos - 1
            } else {
                pos
            };
            if let Err(err) = on_line(&self.buf[head..end]) {
                self.clear();
                return Err(err);
            }
            let (cr, next) = (self.buf[pos] == b'\r', self.buf.get(pos + 1));
            self.after_cr = cr && next.is_none();
            head = pos + 1 + usize::from(cr && next == Some(&b'\n'));
            scan = head;
        }
        if head > 0 {
            self.buf.consume(head);
        }
        self.scan_from = self.buf.len();
        Ok(())
    }
}

/// Incremental NDJSON line framer (`CH_FRAME_NDJSON`) with linear `scan_from` scanning.
#[derive(Default)]
struct NdjsonFramer {
    lines: LineBuf,
}

impl NdjsonFramer {
    fn push(&mut self, bytes: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), &'static str> {
        self.lines.push_lines(
            bytes,
            false,
            "channel ndjson line exceeded max frame length",
            |mut line| {
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line = &line[..line.len() - 1];
                }
                if !line.is_empty() {
                    out.push(line.to_vec());
                }
                Ok(())
            },
        )
    }
}

/// Incremental WHATWG SSE event framer (`CH_FRAME_SSE`) with linear `scan_from` scanning.
#[derive(Default)]
struct SseFramer {
    lines: LineBuf,
    saw_first: bool,
    event: Option<String>,
    /// The event's data lines so far, a line feed after each.
    data: SecureVec,
    data_lines: usize,
}

impl SseFramer {
    fn push(&mut self, bytes: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), &'static str> {
        let (saw_first, event, data, data_lines) = (
            &mut self.saw_first,
            &mut self.event,
            &mut self.data,
            &mut self.data_lines,
        );
        let res = self.lines.push_lines(
            bytes,
            true,
            "channel sse line exceeded max frame length",
            |mut line| {
                if !*saw_first {
                    *saw_first = true;
                    line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
                }
                if line.is_empty() {
                    flush_sse_event(event, data, data_lines, out);
                } else if !line.starts_with(b":") {
                    let text = String::from_utf8_lossy(line);
                    let (field, val) =
                        text.split_once(':').map_or((text.as_ref(), ""), |(f, v)| {
                            (f, v.strip_prefix(' ').unwrap_or(v))
                        });
                    match field {
                        "event" => *event = Some(val.to_owned()),
                        "data" => {
                            let next = data.len().saturating_add(val.len()).saturating_add(1);
                            if next > MAX_FRAME_BYTES || *data_lines >= 65_536 {
                                return Err("channel sse event exceeded max frame length");
                            }
                            *data_lines += 1;
                            data.extend_from_slice(val.as_bytes());
                            data.extend_from_slice(b"\n");
                        }
                        _ => {}
                    }
                }
                Ok(())
            },
        );
        if res.is_err() {
            self.data.clear();
            self.data_lines = 0;
        }
        res
    }
}

impl_one! {
    fn flush_sse_event(event: &mut Option<String>, data: &mut SecureVec, data_lines: &mut usize, out: &mut Vec<Vec<u8>>) { let ev = event.take(); *data_lines = 0; let mut data = std::mem::take(data); let Some(len) = data.len().checked_sub(1) else { return; }; data.truncate(len); if let Some(name) = ev.filter(|n| !matches!(n.as_str(), "" | "message")) { let lines = std::mem::replace(&mut data, SecureVec::from(format!("event: {name}").into_bytes())); for line in lines.split(|&b| b == b'\n') { data.extend_from_slice(b"\ndata: "); data.extend_from_slice(line); } } out.push(data.into_vec()); }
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
        assert_eq!(framer.lines.scan_from, 0);
        assert!(out.is_empty());
        let mut framer2 = SseFramer::default();
        let empty_flood = "data:\n".repeat(70_000);
        assert!(framer2.push(empty_flood.as_bytes(), &mut out).is_err());
        assert_eq!(framer2.lines.scan_from, 0);
        assert!(out.is_empty());
    }

    #[test]
    fn ndjson_and_sse_framers_advance_scan_from_linearly_across_split_chunks_and_crlf() {
        // NDJSON: multi-chunk line advances scan_from to buf.len() with zero rescanning.
        let mut nd = NdjsonFramer::default();
        let mut out = Vec::new();
        nd.push(b"{\"part\":1", &mut out).expect("chunk 1");
        assert!(out.is_empty());
        assert_eq!(nd.lines.scan_from, nd.lines.buf.len());
        nd.push(b",\"more\":2}\r", &mut out)
            .expect("chunk 2 ends with CR");
        assert!(out.is_empty());
        assert_eq!(nd.lines.scan_from, nd.lines.buf.len());
        // Split CRLF + second complete line + trailing partial line.
        nd.push(b"\n{\"second\":true}\n{\"tail\":", &mut out)
            .expect("chunk 3");
        assert_eq!(
            out,
            vec![
                b"{\"part\":1,\"more\":2}".to_vec(),
                b"{\"second\":true}".to_vec()
            ]
        );
        assert_eq!(nd.lines.buf.as_slice(), b"{\"tail\":");
        assert_eq!(nd.lines.scan_from, nd.lines.buf.len());
        nd.push(b"3}\n", &mut out).expect("chunk 4");
        assert_eq!(
            out.last().map(Vec::as_slice),
            Some(b"{\"tail\":3}".as_slice())
        );
        assert!(nd.lines.buf.is_empty());
        assert_eq!(nd.lines.scan_from, 0);

        // Oversized NDJSON line resets scan_from and clears buffer.
        let huge = vec![b'x'; MAX_FRAME_BYTES + 1];
        assert!(nd.push(&huge, &mut out).is_err());
        assert!(nd.lines.buf.is_empty());
        assert_eq!(nd.lines.scan_from, 0);

        // SSE: multi-chunk data line + split CRLF + event dispatch.
        let mut sse = SseFramer::default();
        let mut sse_out = Vec::new();
        sse.push(b"\xEF\xBB\xBFdata: hel", &mut sse_out)
            .expect("c1");
        assert!(sse_out.is_empty());
        assert_eq!(sse.lines.scan_from, sse.lines.buf.len());
        sse.push(b"lo\r", &mut sse_out).expect("c2");
        assert!(sse_out.is_empty());
        assert_eq!(sse.lines.scan_from, sse.lines.buf.len());
        sse.push(b"\ndata: world\r\n\r\ndata: next", &mut sse_out)
            .expect("c3");
        assert_eq!(sse_out, vec![b"hello\nworld".to_vec()]);
        assert_eq!(sse.lines.buf.as_slice(), b"data: next");
        assert_eq!(sse.lines.scan_from, sse.lines.buf.len());
        sse.push(b"\n\n", &mut sse_out).expect("c4");
        assert_eq!(sse_out, vec![b"hello\nworld".to_vec(), b"next".to_vec()]);
        assert!(sse.lines.buf.is_empty());
        assert_eq!(sse.lines.scan_from, 0);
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
        assert_eq!(payload.as_slice(), b"after-drain");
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
                turns: HashMap::new(),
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
        hub.detach(&key, 7, 1, false);
        assert!(hub.entries.lock().expect("lock").contains_key(&key));
        hub.detach(&key, 7, 0, true);
        assert!(!hub.entries.lock().expect("lock").contains_key(&key));
        drop(hub);
        assert!(weak.upgrade().is_none());
    }

    mod fix1_plane {
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::Out;
        use busbar_plugin_sdk::types::Bytes;
        use busbar_plugin_sdk::Plane;

        pub struct IdlePlane;
        pub struct Sess;

        impl Open for IdlePlane {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(IdlePlane)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                    .schema(r#"{"type":"object"}"#)
                    .item_text(pt::D_ROOT_TERM, "fix1chan");
            }
        }

        impl Plane for IdlePlane {
            type Session = Sess;

            fn request(
                &self,
                _h: &Host,
                _req: &PlaneReq<'_>,
                _body: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<Sess, Fail> {
                Ok(Sess)
            }

            fn upstream(
                &self,
                _h: &Host,
                _s: &mut Sess,
                _target: &Target<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }

            fn piece(
                &self,
                _h: &Host,
                _s: &mut Sess,
                _from: u32,
                _exchange: u32,
                _flags: u32,
                _bytes: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }

            fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Plane, IdlePlane, name: "engine-fix1-chan-plane");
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

        busbar_plugin_sdk::plugin!(Transport, IdleTransport, name: "engine-fix1-chan-transport");
    }

    /// What a channel runs on: a plane and a transport that do nothing.
    pub(super) fn fix1_runtime() -> (Arc<Plane>, Arc<Transport>, Arc<SignalHub>) {
        let linked = busbar_host::Linked {
            alias: "engine-fix1-chan-plane",
            plugin: &fix1_plane::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("the plane is admitted");
        let accept = busbar_host::egress::Accept::default();
        let plane = Plane::open(&image, "fix1-plane", b"{}", None, accept).expect("plane opens");
        let linked = busbar_host::Linked {
            alias: "engine-fix1-chan-transport",
            plugin: &fix1_transport::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("the transport is admitted");
        let transport = Transport::open(&image, "fix1-transport").expect("transport opens");
        (plane, Arc::new(transport), Arc::new(SignalHub::default()))
    }

    #[test]
    fn fix1_the_first_attacher_of_a_watched_channel_greets_it() {
        let runtime = fix1_runtime();
        let hub = Arc::new(ChannelHub::default());
        let key: ChanKey = ("up".into(), "k".into(), None);
        let _rx = insert_test_entry(&hub, key.clone(), 1, 1);
        // As a CH_WATCH opens it: heard, watched, never greeted.
        hub.with_entry(&key, 1, |entry| {
            entry.slots.clear();
            let _ = entry.ready_tx.send(None);
        })
        .expect("the watched entry");
        let member = Member {
            upstream: "up".into(),
            ..Member::default()
        };
        let ask = ChannelAsk {
            exchange: 1,
            carrier: p::CARRIER_DEFAULT,
            flags: 0,
            framing: p::CH_FRAME_SSE,
            key: "k".into(),
            head: SecureVec::new(),
        };
        let due = std::time::Duration::from_secs(2);
        complete(async {
            let first = hub.attach(runtime.clone(), &member, &[], None, &ask);
            let first = tokio::time::timeout(due, first)
                .await
                .expect("nobody else greets a watched channel")
                .expect("attached");
            assert!(first.greet, "its first normal attacher greets");
            first.mark_ready(b"hello");
            let second = hub.attach(runtime.clone(), &member, &[], None, &ask);
            let second = tokio::time::timeout(due, second)
                .await
                .expect("the channel is ready")
                .expect("attached");
            assert!(!second.greet, "a channel is greeted once");
            assert_eq!(second.ready_tail, b"hello");
        })
        .expect("a runtime");
    }

    #[test]
    fn fix1_an_api_key_never_opens_a_channel_in_the_clear() {
        let hub = Arc::new(ChannelHub::default());
        let member = Member {
            scheme: "http".into(),
            host: "upstream.example".into(),
            port: 80,
            authority: "upstream.example".into(),
            is_loopback: Some(false),
            accepts_plaintext: true,
            ..Member::default()
        };
        let mut head = Reply::new();
        head.put_pair(g::PAIR, "x-api-key", b"sk-live")
            .expect("fits");
        let key: ChanKey = ("up".into(), "k".into(), None);
        let spawned = hub.spawn_http(
            fix1_runtime(),
            (key, 1, p::CH_FRAME_SSE),
            (&member, &[], head.as_bytes()),
        );
        assert_eq!(
            spawned.err().as_deref(),
            Some("plaintext upstream with credential refused")
        );
    }

    #[tokio::test]
    async fn fix1_a_message_for_a_channel_with_no_writer_is_refused() {
        let hub = Arc::new(ChannelHub::default());
        let key: ChanKey = ("up".into(), "k".into(), None);
        let _rx = insert_test_entry(&hub, key.clone(), 1, 0);
        let mut held = hub
            .with_entry(&key, 1, |entry| {
                entry.serial = true;
                Attachment::from_entry(&hub, key.clone(), entry, 1, (false, false), Vec::new())
            })
            .expect("the entry");
        assert!(
            held.send(p::MSG_ASK, b"{}").await.is_err(),
            "a message nobody can carry is not reported sent"
        );
        let left = hub.with_entry(&key, 1, |entry| {
            (entry.ask_line.len(), entry.serial_sem.available_permits())
        });
        assert_eq!(left, Some((0, 1)), "it holds up no later ask");
    }

    #[test]
    fn fix1_an_ndjson_message_is_one_line() {
        assert_eq!(
            frame_outbound(p::CH_FRAME_NDJSON, b"{\n\"a\":1\r\n}\n\n").as_slice(),
            b"{ \"a\":1  }\n"
        );
    }

    #[test]
    fn fix1_a_refused_streams_body_is_never_delivered() {
        for framing in [p::CH_FRAME_NONE, p::CH_FRAME_NDJSON] {
            let mut head = Reply::new();
            head.put_pod(g::H_STATUS, &U32Rec { value: 503, _r: 0 })
                .expect("fits");
            let mut state = HttpReadState {
                framing,
                ..HttpReadState::default()
            };
            let mut delivered = Vec::new();
            let refused = Event::Head {
                stream: 1,
                end: false,
                head: Records::new(head.as_bytes()),
            };
            state.on_event(refused, &mut delivered);
            let page = Event::Body {
                stream: 1,
                flags: 0,
                bytes: b"{\"error\":\"busy\"}\n",
            };
            state.on_event(page, &mut delivered);
            assert!(delivered.is_empty(), "an error page is no message");
            assert!(state.failed_msg.is_some());
        }
    }

    #[test]
    fn fix1_a_whole_ndjson_body_delivers_its_unterminated_last_line() {
        let read = |last: Event<'_>| {
            let mut state = HttpReadState {
                framing: p::CH_FRAME_NDJSON,
                ..HttpReadState::default()
            };
            let mut delivered = Vec::new();
            let body = Event::Body {
                stream: 1,
                flags: 0,
                bytes: b"{\"a\":1}\n{\"b\":2}",
            };
            state.on_event(body, &mut delivered);
            state.on_event(last, &mut delivered);
            assert!(state.ended);
            delivered
        };
        assert_eq!(read(Event::Reset(1, false)), [b"{\"a\":1}".to_vec()]);
        assert_eq!(
            read(Event::End(1)),
            [b"{\"a\":1}".to_vec(), b"{\"b\":2}".to_vec()]
        );
    }

    #[test]
    fn fix1_a_per_caller_broadcast_with_no_subject_reaches_sessions_with_none() {
        let hub = Arc::new(SignalHub::default());
        let mut unnamed = hub.register(b"topic".to_vec(), None);
        let mut alice = hub.register(b"topic".to_vec(), Some("alice"));
        hub.broadcast(b"topic", b"news", Some(""));
        assert!(alice.rx.try_recv().is_err(), "another caller's session");
        assert!(unnamed.rx.try_recv().is_ok());
    }

    #[test]
    fn fix1_a_bare_cr_ends_an_sse_line() {
        let mut framer = SseFramer::default();
        let mut out = Vec::new();
        framer
            .push(b"data: a\r\rdata: b\r\r", &mut out)
            .expect("fits");
        assert_eq!(out, [b"a".to_vec(), b"b".to_vec()]);
        out.clear();
        for piece in [&b"data: c\r"[..], b"\ndata: d\r", b"\n\r", b"\n"] {
            framer.push(piece, &mut out).expect("fits");
        }
        assert_eq!(out, [b"c\nd".to_vec()], "a split CRLF is one line end");
    }
}

#[cfg(test)]
#[path = "channel_audit_tests.rs"]
mod audit_w1_tests;
