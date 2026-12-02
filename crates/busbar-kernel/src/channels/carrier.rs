// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The channel carrier driver (IF §8.6 CHANNEL, §12.19; PLANE-DRIVER.md slice 7's left list, PLANE-CARRIER): the
//! production [`UpstreamChannels`] of one plane instance.
//!
//! One [`Channel`] per key (upstream, channel key, subject when `CH_PER_CALLER`) holds the live [`Generation`]: the
//! wire (a stdio child or a held request, opened through [`Wires`]), its [`Link`] (ask line, writer queue, greet) and
//! the slots attached to it. An attach joins the live generation, or opens one (a stdio child respawns on the
//! 100 ms doubling schedule and trips on the fifth end inside 60 s, [`Respawn`]). The first attach of a generation
//! greets; the others wait, bounded by the session deadline, until it answers CH_READY.
//!
//! The reader task frames what the wire delivers ([`Framer`]), asks the plane's sessionless `demux` where each
//! message goes ([`Demuxer`]) and routes it by the DEMUX it got: to a slot (DX_FINAL then releases the next serial
//! ask), to the head of the ask line (DX_OUTSTANDING, with the plane's fallback written when the line is empty and
//! counted when there is none), or to every detached session registered under a key (DX_BROADCAST, through
//! [`SessionSignals`]). Delivery is a `try_send` on the slot's bounded channel: the reader never waits on a session.
//! The writer task frames what sessions send and writes it in arrival order. A wire that ends (EOF, error, the
//! writer failing, an overlong message) ends the generation: every attached slot is told (its receiver closes, which
//! an attachment reads as [`ChannelMsg::Ended`]). A generation nothing is attached to for the upstream's idle time
//! is closed without counting as an end.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::plane::{
    CARRIER_STDIO, CH_PER_CALLER, CH_SERIAL, CH_WATCH, DX_BROADCAST, DX_FINAL, DX_OUTSTANDING,
    DX_RESIGHT, P_SIGNAL, P_TEXT,
};
use busbar_ports::plane::core_carrier;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{mpsc, Notify};

use super::budget::{Charge, Claim as BudgetClaim, InstanceBudget, UnitBudget};
use super::frame::{Framer, Framing};
use super::link::{Claim, Link};
use super::protected::GuardedWrite;
use super::respawn::{Respawn, Spawn};
use super::{Attachment, ChannelMsg, ChannelReq, SessionSignals, UpstreamChannels};
use crate::limits::output::OutputBuffer;
use crate::plane_driver::port_channels::Demuxed;
use crate::plugin_records::RecordsDenied;
use crate::upstreams::{UpstreamDef, DEFAULT_IDLE_S};

/// The longest channel key (§8.6 ChanRec).
pub const MAX_KEY: usize = 128;

/// A held stream that ends cleanly sooner than this after it opened counts as an end of the channel (the respawn
/// window paces its reopen and holds it off after the fifth): a member that answers and closes at once is not
/// re-requested in a tight loop (PT2B review #10). A longer stream's clean end (a member's own stream lifetime) is not
/// counted.
const SHORT_STREAM: Duration = Duration::from_secs(10);

/// How long a per-caller held request lives at most (see [`ChannelDriver::with_caller_reauth`]): a subject's
/// revoked or expired grant stops being presented within this, on every replica (the next open re-reads it).
pub const CALLER_REAUTH: Duration = Duration::from_secs(60);

/// How many inbound messages a slot buffers before delivery drops (counted).
pub(crate) const SLOT_QUEUE: usize = 64;

/// How an open wire reads and writes. Dropping `hold` stops the child or closes the request.
pub struct Wire {
    pub read: Box<dyn AsyncRead + Send + Unpin>,
    /// `None` = the far end takes no writes (a held HTTP request): a send on the channel is refused.
    pub write: Option<Box<dyn AsyncWrite + Send + Unpin>>,
    pub hold: Box<dyn Send>,
}

/// Opens the wire of one generation: spawns the child of a CARRIER_STDIO upstream (its argv, resolved env and
/// working directory, a `LocalProgram` pin checked before the first byte is written) or sends the held request of a
/// held-request (core_carrier::HTTP) one (every dial judged by the connector's guard).
pub trait Wires: Send + Sync + 'static {
    fn available(&self, _upstream: &UpstreamDef) -> bool {
        true
    }
    fn open_held<'a>(
        &'a self,
        upstream: &'a UpstreamDef,
        req: &'a ChannelReq<'a>,
        _storage: busbar_contract::storage::StorageSource,
    ) -> BoxFut<'a, Result<Wire, RecordsDenied>> {
        self.open(upstream, req)
    }
    fn open<'a>(
        &'a self,
        upstream: &'a UpstreamDef,
        req: &'a ChannelReq<'a>,
    ) -> BoxFut<'a, Result<Wire, RecordsDenied>>;
}

/// The plane's sessionless `demux` (§8.6 DemuxRec): where one framed inbound message goes. `None` = the plane wrote
/// no DEMUX (slot 0, dropped and audited at debug). A native port error ends this generation. The DEMUX's
/// tail is written into `tail`, the reader's own buffer (cleared first), reused message to message.
pub trait Demuxer: Send + Sync + 'static {
    fn demux(
        &self,
        key: &str,
        message: &[u8],
        tail: &mut Vec<u8>,
    ) -> Result<Option<Demuxed>, busbar_ports::PortError>;
}

/// What the driver says happened, for the audit chain and the sighting scheduler.
pub trait Events: Send + Sync + 'static {
    /// The channel of `upstream` tripped: the fifth child end inside 60 s (`upstream_child_tripped`).
    fn tripped(&self, upstream: &str);
    /// A DEMUX with DX_RESIGHT: the counterparty announced a change; schedule a sighting probe of `upstream`.
    fn resight(&self, upstream: &str);
}

/// [`Events`] that only log.
pub struct LogEvents;

impl Events for LogEvents {
    fn tripped(&self, upstream: &str) {
        tracing::warn!(upstream, "upstream_child_tripped");
    }

    fn resight(&self, upstream: &str) {
        tracing::debug!(upstream, "a channel asked for a sighting");
    }
}

/// What the generation tasks share with the driver.
struct Shared {
    instance: u64,
    owner: busbar_contract::services::Caller,
    budget: InstanceBudget,
    demuxer: Arc<dyn Demuxer>,
    signals: Arc<dyn SessionSignals>,
    events: Arc<dyn Events>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ChanKey {
    command: Option<super::authority::ChannelAuthority>,
    upstream: Box<str>,
    key: Box<str>,
    subject: Option<[u8; 32]>,
}

enum ChannelEntry {
    // A declared child retains its respawn history between generations.
    Command(Arc<Channel>),
    Held(std::sync::Weak<Channel>),
}

impl ChannelEntry {
    fn get(&self) -> Option<Arc<Channel>> {
        match self {
            Self::Command(channel) => Some(channel.clone()),
            Self::Held(channel) => channel.upgrade(),
        }
    }
}

/// The channel table and what lives under its one lock: the entries by key, each member's hold quotas (C.4 N2),
/// and the held channels kept alive for their retry window after a failed open or a wire that failed.
#[derive(Default)]
struct Table {
    entries: HashMap<ChanKey, ChannelEntry>,
    quotas: super::watch::Budget,
    /// (until, channel): a failed held channel's respawn history outlives its last holder for the window.
    cooling: VecDeque<(Instant, Arc<Channel>)>,
}

/// The one lock over the [`Table`].
type Tables = Mutex<Table>;

impl Table {
    /// Takes out the cooled channels whose window passed, for the caller to drop once the table is unlocked (a
    /// channel's drop locks the table).
    fn expired(&mut self, now: Instant) -> Vec<Arc<Channel>> {
        let mut gone = Vec::new();
        while self.cooling.front().is_some_and(|(until, _)| *until <= now) {
            if let Some((_, channel)) = self.cooling.pop_front() {
                gone.push(channel);
            }
        }
        gone
    }
}

/// One hold line's place in its member's quota (C.4 N2): released when the channel that reserved it is dropped.
pub(super) struct Lease {
    table: std::sync::Weak<Tables>,
    member: Box<str>,
    resource: usize,
    /// The subject a per-caller hold counts against (its per-subject cap), if any.
    subject: Option<[u8; 32]>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(table) = self.table.upgrade() {
            table
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .quotas
                .release(&self.member, self.resource, self.subject);
        }
    }
}

struct Channel {
    state: tokio::sync::Mutex<ChanState>,
    policy: JoinPolicy,
    table: std::sync::Weak<Tables>,
    identity: ChanKey,
}

impl Drop for Channel {
    fn drop(&mut self) {
        // Commands retain history until redeclaration. Held entries are weak, and remove only
        // their own incarnation: an older generation must never delete its replacement.
        if self.identity.command.is_some() {
            return;
        }
        if let Some(table) = self.table.upgrade() {
            let mut table = table.lock().unwrap_or_else(PoisonError::into_inner);
            if matches!(table.entries.get(&self.identity), Some(ChannelEntry::Held(weak)) if std::ptr::eq(weak.as_ptr(), self))
            {
                table.entries.remove(&self.identity);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct JoinPolicy {
    carrier: u32,
    flags: u32,
    framing: u32,
}

#[derive(Default)]
struct ChanState {
    respawn: Respawn,
    live: Option<Arc<Generation>>,
    generations: u64,
    /// The channel key a participant's unit funds (its first participant reserves it).
    participant: Option<Charge>,
    /// A hold's line: the instance watch account's key and the member's quota (the first hold reserves it).
    watch: Option<(Charge, Lease)>,
}

/// One incarnation of a channel: a child or a request, until it ends.
struct Generation {
    command: Option<super::authority::ChannelAuthority>,
    number: u64,
    link: Arc<Link>,
    slots: Mutex<HashMap<u64, mpsc::Sender<ChannelMsg>>>,
    read_account: Option<Arc<super::budget::ChannelReadAccount>>,
    watched: AtomicBool,
    first_message: AtomicBool,
    first: Notify,
    next_slot: AtomicU64,
    alive: AtomicBool,
    stopping: AtomicBool,
    /// Ends the generation (the writer failed): one stored permit is enough.
    stop: Notify,
    upstream: Box<str>,
    key: Box<str>,
    framing: Framing,
    subject: Option<[u8; 32]>,
}

impl Generation {
    fn slots(&self) -> std::sync::MutexGuard<'_, HashMap<u64, mpsc::Sender<ChannelMsg>>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The production [`UpstreamChannels`] of one plane instance.
pub struct ChannelDriver {
    shared: Arc<Shared>,
    wires: Arc<dyn Wires>,
    channels: Arc<Tables>,
    held_generations: AtomicU64,
    /// How long a per-caller (CH_PER_CALLER) held request lives before core ends it, so the next attach presents
    /// the subject's credential afresh: the bound on a revoked or expired grant, across replicas.
    caller_reauth: Duration,
}

impl ChannelDriver {
    /// `instance` is the plane instance's runtime id (the signal registry's key); `demuxer` is that plane's `demux`.
    #[must_use]
    pub fn new(
        instance: u64,
        owner: busbar_contract::services::Caller,
        budget: InstanceBudget,
        wires: Arc<dyn Wires>,
        demuxer: Arc<dyn Demuxer>,
        signals: Arc<dyn SessionSignals>,
        events: Arc<dyn Events>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                instance,
                owner,
                budget,
                demuxer,
                signals,
                events,
            }),
            wires,
            channels: Arc::new(Mutex::new(Table::default())),
            held_generations: AtomicU64::new(0),
            caller_reauth: CALLER_REAUTH,
        }
    }

    pub fn with_watch_limits(self, limits: HashMap<Box<str>, super::watch::Limits>) -> Self {
        self.channels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .quotas = super::watch::Budget::new(limits);
        self
    }

    /// Bound the lifetime of a caller-owned generation.
    #[must_use]
    pub fn with_caller_reauth(mut self, every: Duration) -> Self {
        self.caller_reauth = every.min(Duration::from_secs(3600));
        self
    }

    fn check_command(
        &self,
        req: &ChannelReq<'_>,
        upstream: &UpstreamDef,
    ) -> Result<(), RecordsDenied> {
        req.check_command(upstream)?;
        if req.carrier == CARRIER_STDIO
            && !req
                .command
                .is_some_and(|proof| proof.accepts(&self.shared.owner))
        {
            return Err(RecordsDenied::Invalid);
        }
        Ok(())
    }

    /// `upstream` was declared anew (config reload or admin reconfigure): a tripped channel of it may spawn again and
    /// its counted ends are forgotten (§12.19).
    pub async fn redeclared(&self, upstream: &str) {
        let channels: Vec<Arc<Channel>> = self
            .channels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .filter(|(key, _)| &*key.upstream == upstream)
            .filter_map(|(_, entry)| entry.get())
            .collect();
        for channel in channels {
            channel.state.lock().await.respawn.redeclared();
        }
    }

    fn channel(
        &self,
        key: ChanKey,
        budget: &UnitBudget,
        policy: JoinPolicy,
        watch: bool,
    ) -> Result<Arc<Channel>, RecordsDenied> {
        let mut table = self.channels.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = table.expired(Instant::now());
        if let Some(channel) = table.entries.get(&key).and_then(ChannelEntry::get) {
            drop(table);
            drop(expired);
            // H2: a hold's role is outside the channel's identity, and it takes the channel's CH_SERIAL as it is.
            let joins = if watch {
                channel.policy.carrier == policy.carrier
                    && channel.policy.framing == policy.framing
                    && channel.policy.flags & CH_PER_CALLER == policy.flags & CH_PER_CALLER
            } else {
                channel.policy == policy
            };
            return if joins {
                Ok(channel)
            } else {
                Err(RecordsDenied::Invalid)
            };
        }
        // A replaced command entry holds its channel, whose drop may lock the table: dropped once it is unlocked.
        let replaced = table.entries.remove(&key);
        let claim = BudgetClaim {
            keys: 1,
            ..BudgetClaim::default()
        };
        let charge = if watch {
            None
        } else if let Ok(charge) = budget.reserve(claim, None) {
            Some(charge)
        } else {
            drop(table);
            drop((replaced, expired));
            return Err(RecordsDenied::Unavailable);
        };
        let channel = Arc::new(Channel {
            state: tokio::sync::Mutex::new(ChanState {
                participant: charge,
                ..ChanState::default()
            }),
            policy,
            table: Arc::downgrade(&self.channels),
            identity: key.clone(),
        });
        let entry = if key.command.is_some() {
            ChannelEntry::Command(channel.clone())
        } else {
            ChannelEntry::Held(Arc::downgrade(&channel))
        };
        table.entries.insert(key, entry);
        drop(table);
        drop((replaced, expired));
        Ok(channel)
    }

    fn reserve_watch(
        &self,
        upstream: &str,
        key: &str,
        subject: Option<[u8; 32]>,
    ) -> Result<(Charge, Lease), RecordsDenied> {
        let resource = self
            .channels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .quotas
            .reserve(upstream, key, subject)
            .ok_or(RecordsDenied::Unavailable)?;
        let member = Lease {
            table: Arc::downgrade(&self.channels),
            member: upstream.into(),
            resource,
            subject,
        };
        let charge = self
            .shared
            .budget
            .watch_reserve(BudgetClaim {
                keys: 1,
                ..BudgetClaim::default()
            })
            .map_err(|_| RecordsDenied::Unavailable)?;
        Ok((charge, member))
    }

    /// The live generation of `channel`, or a new one: a stdio child waits out its respawn delay and refuses
    /// (`Unavailable`) once tripped; a wire that cannot be opened is an end of it.
    async fn generation(
        &self,
        channel: &Arc<Channel>,
        upstream: &UpstreamDef,
        req: &ChannelReq<'_>,
        framing: Framing,
        key: &ChanKey,
    ) -> Result<Arc<Generation>, RecordsDenied> {
        let stdio = req.carrier == CARRIER_STDIO;
        let mut state = channel.state.lock().await;
        self.check_command(req, upstream)?;
        if let Some(live) = &state.live {
            if live.stopping.load(Ordering::Acquire) {
                return Err(RecordsDenied::Unavailable);
            }
            if live.alive.load(Ordering::Acquire) {
                return Ok(Arc::clone(live));
            }
        }
        state.live = None;
        if stdio || req.flags & CH_WATCH != 0 {
            loop {
                let next = if stdio {
                    state.respawn.next(Instant::now())
                } else {
                    state.respawn.next_held(Instant::now())
                };
                match next {
                    Spawn::Now => break,
                    Spawn::After(wait) => tokio::time::sleep(wait).await,
                    Spawn::Tripped => return Err(RecordsDenied::Unavailable),
                }
            }
        }
        self.check_command(req, upstream)?;
        // An existing participant generation keeps its original account until a hold can fund
        // promotion. A new hold reserves its separate line quota before any wire opens.
        if req.flags & CH_WATCH != 0 && state.watch.is_none() {
            state.watch = Some(self.reserve_watch(&upstream.name, req.key, key.subject)?);
        }
        let read_account = (!stdio)
            .then(|| super::budget::ChannelReadAccount::new(req.budget, &self.shared.budget));
        if req.flags & CH_WATCH != 0 {
            read_account
                .as_ref()
                .ok_or(RecordsDenied::Invalid)?
                .promote()
                .map_err(|_| RecordsDenied::Unavailable)?;
        }
        let source = read_account
            .as_ref()
            .map_or_else(|| req.budget.storage(), |account| account.source());
        let framer = Framer::bounded(
            framing,
            source.clone(),
            if req.flags & CH_WATCH != 0 {
                64 << 10
            } else {
                super::frame::MAX_MESSAGE
            },
        )
        .map_err(|_| RecordsDenied::Unavailable)?;
        let read_buffer = OutputBuffer::with_source(&source, 16 * 1024)
            .map_err(|_| RecordsDenied::Unavailable)?;
        let opened_at = tokio::time::Instant::now();
        let opened = if stdio {
            self.wires.open(upstream, req).await
        } else {
            self.wires.open_held(upstream, req, source.clone()).await
        };
        let wire = match opened {
            Ok(wire) => wire,
            Err(denied) => {
                if stdio || req.flags & CH_WATCH != 0 {
                    if state.respawn.ended(Instant::now()) {
                        self.shared.events.tripped(&upstream.name);
                    }
                    if !stdio {
                        cool(&channel.table, Arc::clone(channel));
                    }
                }
                return Err(denied);
            }
        };
        self.check_command(req, upstream)?;
        let (link, queue) = Link::new(
            req.flags & CH_SERIAL != 0,
            framing,
            self.shared.budget.link(),
        );
        let number = if stdio {
            state.generations = state
                .generations
                .checked_add(1)
                .ok_or(RecordsDenied::Unavailable)?;
            state.generations
        } else {
            // Held keys are released on end. A later attach still receives a fresh generation.
            self.held_generations
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map_err(|_| RecordsDenied::Unavailable)?
                + 1
        };
        let generation = Arc::new(Generation {
            command: key.command.clone(),
            number,
            link,
            slots: Mutex::new(HashMap::new()),
            read_account,
            watched: AtomicBool::new(req.flags & CH_WATCH != 0),
            first_message: AtomicBool::new(false),
            first: Notify::new(),
            next_slot: AtomicU64::new(1),
            alive: AtomicBool::new(true),
            stopping: AtomicBool::new(false),
            stop: Notify::new(),
            upstream: key.upstream.clone(),
            key: req.key.into(),
            framing,
            subject: key.subject,
        });
        state.live = Some(Arc::clone(&generation));
        // A generation nothing is attached to for the idle time is closed (not an end the respawn schedule
        // counts): at the upstream's `command.idle_s` (0, or no command: the default). A stdio child has one only
        // with a command; a held request always does, so a held stream never outlives its last attachment by more
        // than that.
        let idle_s =
            upstream
                .command
                .as_ref()
                .map_or(DEFAULT_IDLE_S, |command| match command.idle_s {
                    0 => DEFAULT_IDLE_S,
                    idle_s => idle_s,
                });
        let idle = (!stdio || upstream.command.is_some()).then(|| Duration::from_secs(idle_s));
        let run = Run {
            opened_at,
            shared: Arc::clone(&self.shared),
            channel: Arc::clone(channel),
            generation: Arc::clone(&generation),
            stdio,
            idle,
            reopen: (!stdio).then(|| HeldOpen {
                wires: self.wires.clone(),
                upstream: upstream.clone(),
                budget: req.budget.clone(),
                flags: req.flags,
                framing: req.framing,
                key: req.key.into(),
                subject: req.subject,
                principal: req.principal.map(Into::into),
                head: req.head.rest().to_vec(),
                storage: source.clone(),
            }),
            reauth: (!stdio && key.subject.is_some()).then_some(self.caller_reauth),
        };
        tokio::spawn(run.run(wire, queue, framer, read_buffer));
        Ok(generation)
    }

    async fn join(
        &self,
        channel: &Arc<Channel>,
        upstream: &UpstreamDef,
        req: &ChannelReq<'_>,
        framing: Framing,
        key: &ChanKey,
    ) -> Result<Attachment, RecordsDenied> {
        if req.flags & CH_WATCH == 0 {
            let mut state = channel.state.lock().await;
            if state.participant.is_none() {
                state.participant = Some(
                    req.budget
                        .reserve(
                            BudgetClaim {
                                keys: 1,
                                ..BudgetClaim::default()
                            },
                            None,
                        )
                        .map_err(|_| RecordsDenied::Unavailable)?,
                );
            }
        }
        // Reserve before a child/request can open or a greeting can be claimed. The same actual
        // unit owns this lease while waiting and after publication; cancellation drops it.
        let claim = BudgetClaim {
            leases: 1,
            ..BudgetClaim::default()
        };
        let lease = if req.flags & CH_WATCH != 0 {
            self.shared.budget.watch_reserve(claim)
        } else {
            req.budget.reserve(claim, None)
        }
        .map_err(|_| RecordsDenied::Unavailable)?;
        if req.flags & CH_WATCH != 0 {
            let generation = self
                .generation(channel, upstream, req, framing, key)
                .await?;
            {
                let mut state = channel.state.lock().await;
                let new = if state.watch.is_none() {
                    Some(self.reserve_watch(&upstream.name, req.key, key.subject)?)
                } else {
                    None
                };
                // On refusal the temporary quota reservations drop and existing participants
                // retain every byte of their old account. A repeated hold pays no second charge.
                generation
                    .read_account
                    .as_ref()
                    .ok_or(RecordsDenied::Invalid)?
                    .promote()
                    .map_err(|_| RecordsDenied::Unavailable)?;
                if let Some(new) = new {
                    state.watch = Some(new);
                }
            }
            generation.watched.store(true, Ordering::Release);
            let (tx, rx) = mpsc::channel(1);
            let attachment = Attachment::linked_reserved(
                generation.link.clone(),
                req.budget.clone(),
                lease,
                super::AttachAt {
                    generation: generation.number,
                    slot: 0,
                    greet: false,
                },
                bytes::Bytes::new(),
                rx,
            )?;
            // The hold's receiver ends with the generation (or when it can no longer be held: past MAX_FANOUT).
            if !generation.alive.load(Ordering::Acquire) || !generation.link.keep(tx) {
                return Err(RecordsDenied::Unavailable);
            }
            loop {
                // Register before testing the condition so the first frame cannot race this waiter.
                let notified = generation.first.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !generation.alive.load(Ordering::Acquire) {
                    return Err(RecordsDenied::Unavailable);
                }
                if generation.first_message.load(Ordering::Acquire) {
                    return Ok(attachment);
                }
                notified.await;
            }
        }
        'generations: loop {
            self.check_command(req, upstream)?;
            let generation = self
                .generation(channel, upstream, req, framing, key)
                .await?;
            let slot = generation
                .next_slot
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                    next.checked_add(1)
                })
                .map_err(|_| RecordsDenied::Unavailable)?;
            let (greet, ready_tail) = loop {
                if let Err(denied) = self.check_command(req, upstream) {
                    generation.link.release_greet(slot);
                    return Err(denied);
                }
                match generation.link.claim_greet(slot) {
                    Claim::Greeter => break (true, bytes::Bytes::new()),
                    Claim::Ready(tail) => {
                        generation.link.pass_on();
                        break (false, tail);
                    }
                    Claim::Wait => {
                        if !generation.alive.load(Ordering::Acquire) {
                            generation.link.pass_on();
                            continue 'generations;
                        }
                        generation.link.greet_released().await;
                        if !generation.alive.load(Ordering::Acquire) {
                            generation.link.pass_on();
                            continue 'generations;
                        }
                    }
                }
            };
            let (tx, rx) = mpsc::channel(SLOT_QUEUE);
            if let Err(denied) = self.check_command(req, upstream) {
                generation.link.release_greet(slot);
                return Err(denied);
            }
            {
                let mut slots = generation.slots();
                if !generation.alive.load(Ordering::Acquire) {
                    drop(slots);
                    generation.link.pass_on();
                    continue 'generations;
                }
                slots.retain(|_, tx| !tx.is_closed());
                if slots.len() >= 256 {
                    generation.link.release_greet(slot);
                    return Err(RecordsDenied::Unavailable);
                }
                slots.insert(slot, tx);
            }
            let attached = Attachment::linked_reserved(
                Arc::clone(&generation.link),
                req.budget.clone(),
                lease,
                super::AttachAt {
                    generation: generation.number,
                    slot,
                    greet,
                },
                ready_tail,
                rx,
            );
            if attached.is_err() {
                generation.slots().remove(&slot);
                generation.link.release_greet(slot);
            }
            return attached;
        }
    }
}

impl UpstreamChannels for ChannelDriver {
    fn attach<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        upstream: &'a UpstreamDef,
        req: ChannelReq<'a>,
    ) -> BoxFut<'a, Result<Attachment, RecordsDenied>> {
        let (deadline, instance) = (plane.deadline, plane.instance);
        Box::pin(async move {
            self.check_command(&req, upstream)?;
            if instance != self.shared.instance || !self.shared.budget.accepts_unit(req.budget) {
                return Err(RecordsDenied::Invalid);
            }
            if req.flags & CH_WATCH != 0 && !self.wires.available(upstream) {
                return Err(RecordsDenied::Unavailable);
            }
            let framing = Framing::of(req.framing).ok_or(RecordsDenied::Invalid)?;
            if !matches!(req.carrier, CARRIER_STDIO | core_carrier::HTTP) || req.key.len() > MAX_KEY
            {
                return Err(RecordsDenied::Invalid);
            }
            if req.flags & CH_WATCH != 0 && req.carrier == CARRIER_STDIO {
                return Err(RecordsDenied::Invalid);
            }
            let subject = if req.flags & CH_PER_CALLER != 0 {
                if req.flags & CH_WATCH != 0 {
                    let principal = req
                        .principal
                        .filter(|subject| {
                            !subject.is_empty() && *subject != crate::auth::native_chain::ANONYMOUS
                        })
                        .ok_or(RecordsDenied::Invalid)?;
                    if req.subject != Some(busbar_contract::crypto::sha256(principal.as_bytes())) {
                        return Err(RecordsDenied::Invalid);
                    }
                }
                Some(req.subject.ok_or(RecordsDenied::Invalid)?)
            } else {
                None
            };
            let key = ChanKey {
                command: (req.carrier == CARRIER_STDIO)
                    .then(|| req.command.cloned())
                    .flatten(),
                upstream: upstream.name.clone(),
                key: req.key.into(),
                subject,
            };
            let policy = JoinPolicy {
                carrier: req.carrier,
                flags: req.flags & !CH_WATCH,
                framing: req.framing,
            };
            let channel =
                self.channel(key.clone(), req.budget, policy, req.flags & CH_WATCH != 0)?;
            let until = tokio::time::Instant::from_std(deadline);
            match tokio::time::timeout_at(until, self.join(&channel, upstream, &req, framing, &key))
                .await
            {
                Ok(attached) => attached,
                Err(_) => Err(RecordsDenied::Unavailable),
            }
        })
    }
}

/// A failed held channel keeps its retry history for the window (H8 hold-off): the table holds it until then.
fn cool(table: &std::sync::Weak<Tables>, channel: Arc<Channel>) {
    let Some(table) = table.upgrade() else {
        return;
    };
    let now = Instant::now();
    let mut held = table.lock().unwrap_or_else(PoisonError::into_inner);
    held.cooling
        .push_back((now + super::respawn::WINDOW, channel));
    let expired = held.expired(now);
    drop(held);
    drop(expired);
}

/// How a generation's reader stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// The wire ended or failed: a child exit, a dropped request.
    Wire,
    /// The far end closed its successful response cleanly.
    Eof,
    /// Nothing was attached for the idle time: core closed it; not an end of the child.
    Idle,
}

/// The tasks of one generation.
struct Run {
    opened_at: tokio::time::Instant,
    shared: Arc<Shared>,
    channel: Arc<Channel>,
    generation: Arc<Generation>,
    stdio: bool,
    idle: Option<Duration>,
    reauth: Option<Duration>,
    reopen: Option<HeldOpen>,
}

struct HeldOpen {
    wires: Arc<dyn Wires>,
    upstream: UpstreamDef,
    budget: UnitBudget,
    flags: u32,
    framing: u32,
    key: Box<str>,
    subject: Option<[u8; 32]>,
    principal: Option<Box<str>>,
    head: Vec<u8>,
    storage: busbar_contract::storage::StorageSource,
}

impl HeldOpen {
    async fn open(&self) -> Result<Wire, RecordsDenied> {
        let req = ChannelReq {
            principal: self.principal.as_deref(),
            command: None,
            budget: &self.budget,
            exchange: 0,
            carrier: core_carrier::HTTP,
            flags: self.flags,
            framing: self.framing,
            key: &self.key,
            subject: self.subject,
            head: busbar_plugin_sdk::records::Records::new(&self.head),
        };
        tokio::time::timeout(
            Duration::from_secs(30),
            self.wires
                .open_held(&self.upstream, &req, self.storage.clone()),
        )
        .await
        .map_err(|_| RecordsDenied::Unavailable)?
    }
}

impl Run {
    async fn run(
        self,
        wire: Wire,
        queue: mpsc::Receiver<GuardedWrite>,
        mut framer: Framer,
        mut buf: OutputBuffer,
    ) {
        let Wire {
            mut read,
            write,
            mut hold,
        } = wire;
        let writer = tokio::spawn(write_loop(Arc::clone(&self.generation), write, queue));
        let expires = self.opened_at + self.reauth.unwrap_or(Duration::from_secs(3600 * 24 * 365));
        let poll = self
            .idle
            .into_iter()
            .chain(self.reauth)
            .min()
            .map_or(Duration::from_secs(3600), |every| {
                (every / 4).clamp(Duration::from_millis(10), Duration::from_secs(5))
            });
        let mut check = tokio::time::Instant::now() + poll;
        let mut discard_tail = false;
        // The plane's DEMUX tail of each message, written into one buffer the run reuses.
        let mut tail = Vec::new();
        // When the stream in hand opened: an end soon after it is a failure the respawn window counts (#10).
        let mut stream_opened = Instant::now();
        let end = 'streams: loop {
            let end = 'reads: loop {
                if self.generation.stopping.load(Ordering::Acquire) {
                    break End::Wire;
                }
                if self.generation.watched.load(Ordering::Acquire)
                    && framer.limit(64 << 10).is_err()
                {
                    discard_tail = true;
                    break End::Wire;
                }
                let loan = match buf.read_loan() {
                    Ok(loan) => loan,
                    Err(_) => break End::Wire,
                };
                tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(expires), if self.reauth.is_some() => break End::Idle,
                    got = read.read(loan) => match got {
                        Ok(0) => break End::Eof,
                        Err(_) => break End::Wire,
                        Ok(n) => {
                            buf.truncate(n);
                            let mut bytes = buf.as_ref();
                            loop {
                                match framer.feed(&mut bytes) {
                                    Ok(Some(message)) => self.deliver(message, &mut tail).await,
                                    Ok(None) => break,
                                    Err(_) => { discard_tail = true; break 'reads End::Wire; }
                                }
                            }
                        },
                    },
                    () = self.generation.stop.notified() => break End::Wire,
                    () = tokio::time::sleep_until(check) => {
                        check = tokio::time::Instant::now() + poll;
                        if self.idle.is_some_and(|idle| self.generation.link.idle() >= idle) {
                            break End::Idle;
                        }
                    }
                }
            };
            if matches!(end, End::Wire | End::Eof) && !discard_tail {
                if let Ok(Some(last)) = framer.finish() {
                    self.deliver(last, &mut tail).await;
                }
            }
            let has_holders = self.generation.link.holders();
            if end == End::Eof && has_holders {
                if let Some(reopen) = &self.reopen {
                    // Close the previous wire before opening its replacement.
                    drop(std::mem::replace(&mut read, Box::new(tokio::io::empty())));
                    drop(std::mem::replace(&mut hold, Box::new(())));
                    // A clean stream end keeps holders and the generation identity, and never loops tight: a stream
                    // that ended within SHORT_STREAM of its open counts as an end under the respawn window, so a member
                    // that answers and closes at once is reopened 100 ms doubling and then held off (its holds end);
                    // a long stream's clean end waits the first delay. A caller-owned stream still ends at its reauth.
                    let now = Instant::now();
                    let next = {
                        let mut state = self.channel.state.lock().await;
                        if now.saturating_duration_since(stream_opened) < SHORT_STREAM
                            && state.respawn.ended(now)
                        {
                            self.shared.events.tripped(&self.generation.upstream);
                        }
                        state.respawn.next_held(now)
                    };
                    let wait = match next {
                        Spawn::Now => super::respawn::delay(1).unwrap_or(Duration::ZERO),
                        Spawn::After(wait) => wait,
                        Spawn::Tripped => break 'streams End::Wire,
                    };
                    let opening = async {
                        tokio::time::sleep(wait).await;
                        reopen.open().await
                    };
                    let opened = tokio::select! {
                        biased;
                        () = tokio::time::sleep_until(expires), if self.reauth.is_some() => break 'streams End::Idle,
                        opened = opening => opened,
                    };
                    match opened {
                        Ok(wire) => {
                            read = wire.read;
                            hold = wire.hold;
                            stream_opened = Instant::now();
                            match Framer::bounded(
                                self.generation.framing,
                                reopen.storage.clone(),
                                64 << 10,
                            ) {
                                Ok(next) => framer = next,
                                Err(_) => break 'streams End::Wire,
                            }
                            continue 'streams;
                        }
                        Err(_) => break 'streams End::Wire,
                    }
                }
            }
            break 'streams end;
        };
        drop(read);
        let mut state = self.channel.state.lock().await;
        if self.stdio && matches!(end, End::Wire | End::Eof) && state.respawn.ended(Instant::now())
        {
            self.shared.events.tripped(&self.generation.upstream);
        }
        if self.reopen.is_some() && end == End::Wire {
            if state.respawn.ended(Instant::now()) {
                self.shared.events.tripped(&self.generation.upstream);
            }
            cool(&self.channel.table, Arc::clone(&self.channel));
        }
        self.generation.alive.store(false, Ordering::Release);
        self.generation.stopping.store(true, Ordering::Release);
        let _ = self.generation.link.ended();
        writer.abort();
        // The state lock prevents a replacement generation from opening until the writer's
        // actual future has dropped every queued/in-progress payload and its account guards.
        let _ = writer.await;
        self.generation.slots().clear();
        self.generation.first.notify_waiters();
        self.generation.link.pass_on();
        if state
            .live
            .as_ref()
            .is_some_and(|live| Arc::ptr_eq(live, &self.generation))
        {
            state.live = None;
        }
        // The wire goes last: whoever sees the child gone finds its generation already ended.
        drop(hold);
        drop(state);
    }

    /// One framed inbound message: asks the plane where it goes and routes it.
    async fn deliver(&self, message: bytes::Bytes, tail: &mut Vec<u8>) {
        let generation = &self.generation;
        if generation.stopping.load(Ordering::Acquire) {
            return;
        }
        // Once per generation: its first message releases the holds waiting for it (M2). Every later message pays
        // one relaxed load.
        if !generation.first_message.load(Ordering::Relaxed)
            && !generation.first_message.swap(true, Ordering::AcqRel)
        {
            generation.first.notify_waiters();
        }
        // The plane's `demux` is one direct entry on this task (a panic answers FAULT, a stuck entry is the
        // watchdog's).
        let routed = match self.shared.demuxer.demux(&generation.key, &message, tail) {
            Ok(routed) => routed,
            Err(_) => {
                generation.stopping.store(true, Ordering::Release);
                generation.stop.notify_one();
                return;
            }
        };
        if !generation.alive.load(Ordering::Acquire) || generation.stopping.load(Ordering::Acquire)
        {
            return;
        }
        let Some(demuxed) = routed else {
            tracing::debug!(
                upstream = &*generation.upstream,
                "a channel message had no slot"
            );
            return;
        };
        if demuxed.flags & DX_RESIGHT != 0 {
            self.shared.events.resight(&generation.upstream);
        }
        if demuxed.slot != 0 {
            self.to_slot(demuxed.slot, message);
            if demuxed.flags & DX_FINAL != 0 {
                generation.link.finished(demuxed.slot);
            }
        } else if demuxed.flags & DX_OUTSTANDING != 0 {
            match generation.link.head() {
                Some(slot) => self.to_slot(slot, message),
                None if tail.is_empty() => {
                    metrics::counter!(crate::snapshot::PLANE_CHANNEL_UNATTRIBUTED_TOTAL)
                        .increment(1);
                }
                None => {
                    let sent = GuardedWrite::fallback(
                        &self.shared.budget,
                        generation.link.budget(),
                        generation.framing,
                        &tail[..],
                    )
                    .ok()
                    .is_some_and(|message| generation.link.write(message).is_ok());
                    if !sent {
                        metrics::counter!(crate::snapshot::PLANE_CHANNEL_UNATTRIBUTED_TOTAL)
                            .increment(1);
                    }
                }
            }
        } else if demuxed.flags & DX_BROADCAST != 0 {
            let reached = if let Some(authority) = &generation.command {
                self.shared.signals.signal_command(
                    self.shared.instance,
                    authority,
                    &tail[..],
                    P_SIGNAL | P_TEXT,
                    &message,
                )
            } else {
                self.shared.signals.signal(
                    self.shared.instance,
                    &tail[..],
                    generation.subject,
                    P_SIGNAL | P_TEXT,
                    &message,
                )
            };
            tracing::debug!(reached, "a channel message was broadcast");
        } else {
            tracing::debug!(
                upstream = &*generation.upstream,
                "a channel message was dropped"
            );
        }
    }

    fn to_slot(&self, slot: u64, message: bytes::Bytes) {
        let tx = self.generation.slots().get(&slot).cloned();
        match tx {
            Some(tx) => {
                if slot_queue_full(&tx, message) {
                    metrics::counter!(crate::snapshot::PLANE_CHANNEL_SLOT_FULL_TOTAL).increment(1);
                }
            }
            None => tracing::debug!(slot, "a channel message named a slot that is gone"),
        }
    }
}

/// Deliver once; only a live receiver with no room contributes to SLOT_FULL.
fn slot_queue_full(tx: &mpsc::Sender<ChannelMsg>, message: bytes::Bytes) -> bool {
    matches!(
        tx.try_send(ChannelMsg::Message(message)),
        Err(mpsc::error::TrySendError::Full(_))
    )
}

/// Writes what sessions send, framed, in arrival order. A wire with no write side refuses sends (the queue closes).
async fn write_loop(
    generation: Arc<Generation>,
    write: Option<Box<dyn AsyncWrite + Send + Unpin>>,
    mut queue: mpsc::Receiver<GuardedWrite>,
) {
    let Some(mut write) = write else {
        drop(queue);
        return;
    };
    while let Some(message) = queue.recv().await {
        if message.write(&mut write).await.is_err() {
            generation.stopping.store(true, Ordering::Release);
            generation.stop.notify_one();
            return;
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod slot_queue_tests {
    use super::*;

    #[test]
    fn only_a_full_slot_counts_as_backpressure() {
        let (tx, rx) = mpsc::channel(1);
        assert!(!slot_queue_full(&tx, bytes::Bytes::new()));
        assert!(slot_queue_full(&tx, bytes::Bytes::new()));
        drop(rx);
        assert!(!slot_queue_full(&tx, bytes::Bytes::new()));
    }
}
