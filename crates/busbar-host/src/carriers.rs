// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Thread-per-core listeners (one accept thread) and upstream client connections over transport plugins.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::net::{SocketAddr, ToSocketAddrs as _};
use std::pin::{pin, Pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::errors::Refusal;
#[cfg(test)]
use busbar_plugin_sdk::host_side::vt;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::transport as t;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tokio_rustls::TlsAcceptor;

use crate::image::Image;
use crate::kinds::{
    append_wiped, clear_wiped, wipe_bytes, Conn, Event, Flow, Session, Transport, ROLE_CLIENT,
    ROLE_SERVER,
};

const BOOT_FATAL: u16 = 9007;
const READ: usize = 16 * 1024;
const BACKLOG: i32 = 1024;
/// Default per-request body cap (`limits.request_body_max_bytes`, 32 MiB); larger bodies return 413.
pub const BODY_MAX: usize = 32 * 1024 * 1024;
/// Default request/idle read timeout (`limits.request_body_read_timeout_secs`).
pub const READ_TIMEOUT_DEFAULT: Duration = Duration::from_secs(30);
/// Process-wide request body buffer budget (256 MiB).
pub const BODY_BUDGET_BYTES: usize = 256 * 1024 * 1024;
/// Portion of [`BODY_BUDGET_BYTES`] reserved for the operator listener (32 MiB).
pub const BODY_BUDGET_ADMIN_RESERVE: usize = 32 * 1024 * 1024;
const BODY_FLOOR_BPS: usize = 1024;
const BODY_FLOOR_GRACE: Duration = Duration::from_secs(10);
const INPUT_CAP: usize = 1024 * 1024;
/// The most data plane workers [`workers`] answers, however many cores the host has.
pub const MAX_WORKERS: usize = 128;

/// Process-wide (or test-injected) atomic byte budget shared across buffered request bodies.
#[derive(Debug)]
pub struct BodyBudget {
    used: AtomicUsize,
    cap: usize,
}

impl BodyBudget {
    impl_one! {
        #[must_use]
        pub const fn new(cap: usize) -> Self { Self { used: AtomicUsize::new(0), cap } }
        #[must_use]
        pub fn used(&self) -> usize { self.used.load(Ordering::Acquire) }
        /// Atomically reserves `bytes`, respecting `reserve` bytes held back for higher-priority listeners.
        pub fn try_charge(&self, bytes: usize, reserve: usize) -> bool { let limit = self.cap.saturating_sub(reserve); bytes == 0 || self.used.fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| c.checked_add(bytes).filter(|&n| n <= limit)).is_ok() }
        pub fn release(&self, bytes: usize) { if bytes > 0 { let _ = self.used.fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| Some(c.saturating_sub(bytes))); } }
    }
}

static GLOBAL_BODY_BUDGET: BodyBudget = BodyBudget::new(BODY_BUDGET_BYTES);
/// Per-worker lease carved out of the non-admin body budget reserve (1 MiB).
const WORKER_LEASE_BYTES: usize = 1024 * 1024;
const BODY_STASH_BUF_MAX: usize = 16 * 1024;
const BODY_STASH_MAX_BUFS: usize = 8;
const BODY_STASH_MAX_BYTES: usize = 64 * 1024;
const READ_STASH_MAX_BUFS: usize = 4;
const WORKER_IDLE_REAP: Duration = Duration::from_secs(4);
const PEER_BODY_MAX: usize = 64 * 1024 * 1024;
const PEER_TABLE_MAX: usize = 4096;
const PEER_FALLBACK_SLOTS: usize = 1024;
const PEER_LEASE_BYTES: usize = 256 * 1024;

impl_one! {
    fn cached_now() -> Instant { busbar_plugin_sdk::host_side::cached_mono_instant() }
    fn cached_tokio_now() -> tokio::time::Instant { tokio::time::Instant::from_std(cached_now()) }
    /// Returns the process-wide 256 MiB request body buffer budget.
    #[must_use]
    pub fn global_body_budget() -> &'static BodyBudget { &GLOBAL_BODY_BUDGET }
    /// The workers the data plane runs: one per core, clamped to any Linux cgroup CPU quota.
    pub fn workers() -> usize { let host = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get); cgroup_cpu_quota().map_or(host, |q| host.min(q)).clamp(1, MAX_WORKERS) }
    fn cgroup_cpu_quota() -> Option<usize> { #[cfg(target_os = "linux")] { if let Ok(s) = std::fs::read_to_string("/sys/fs/cgroup/cpu.max") { let mut p = s.split_whitespace(); if let (Some(q), Some(per)) = (p.next().and_then(|v| v.parse::<u64>().ok()), p.next().and_then(|v| v.parse::<u64>().ok())) { if per > 0 && q > 0 { return usize::try_from(q.div_ceil(per)).ok().map(|n| n.max(1)); } } } else if let (Ok(qs), Ok(ps)) = (std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"), std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_period_us")) { if let (Ok(q), Ok(per)) = (qs.trim().parse::<u64>(), ps.trim().parse::<u64>()) { if q > 0 && per > 0 { return usize::try_from(q.div_ceil(per)).ok().map(|n| n.max(1)); } } } } None }
    fn alpn_str(raw: Option<&[u8]>, fallback: &str) -> String { raw.and_then(|p| std::str::from_utf8(p).ok()).unwrap_or(fallback).to_owned() }
    fn new_timer() -> Timer { Box::pin(tokio::time::sleep(Duration::ZERO)) }
    pub fn request_shutdown() { SHUTDOWN_TRIGGER.notify_waiters(); }
    fn warn(what: &str, why: &str) { crate::console(2, format_args!(" WARN busbar: connection {what} failed: {why}")); }
    struct WorkerLease { budget: Option<&'static BodyBudget>, reserve: usize, avail: usize }
    impl WorkerLease { fn flush(&mut self) { if let Some(b) = self.budget.take() { b.release(std::mem::take(&mut self.avail)); } } fn align(&mut self, b: &'static BodyBudget, r: usize) { if self.budget.is_some_and(|cur| !std::ptr::eq(cur, b) || self.reserve != r) { self.flush(); } } }
    impl Drop for WorkerLease { fn drop(&mut self) { self.flush(); } }
    struct PeerLease { peer: Option<PeerCounter>, avail: usize } static PEER_LEASES: AtomicUsize = AtomicUsize::new(0); // The leases that are out: the cap of a source leaves room for them.
    impl PeerLease { fn flush(&mut self) { if let Some(p) = self.peer.take() { p.release(std::mem::take(&mut self.avail)); PEER_LEASES.fetch_sub(1, Ordering::AcqRel); } } fn align(&mut self, p: &PeerCounter) { if self.peer.as_ref().is_some_and(|cur| !cur.same(p)) { self.flush(); } } }
    impl Drop for PeerLease { fn drop(&mut self) { self.flush(); } }
    struct BodyStash { bufs: Vec<Vec<u8>>, bytes: usize }
    impl BodyStash { fn take(&mut self) -> Vec<u8> { self.bufs.pop().map_or_else(Vec::new, |b| { self.bytes = self.bytes.saturating_sub(b.capacity()); b }) } fn give(&mut self, mut buf: Vec<u8>) { clear_wiped(&mut buf); let cap = buf.capacity(); if cap > 0 && cap <= BODY_STASH_BUF_MAX && self.bufs.len() < BODY_STASH_MAX_BUFS && self.bytes.saturating_add(cap) <= BODY_STASH_MAX_BYTES { self.bytes += cap; self.bufs.push(buf); } } fn clear(&mut self) { self.bufs.clear(); self.bytes = 0; } }
    fn take_body_buf() -> Vec<u8> { BODY_STASH.try_with(|c| c.borrow_mut().take()).unwrap_or_default() }
    fn return_body_buf(mut buf: Vec<u8>) { if BODY_STASH.try_with(|c| c.borrow_mut().give(std::mem::take(&mut buf))).is_err() { clear_wiped(&mut buf); } }
    const READ_INITIAL: usize = 4 * 1024; const READ_LARGE: usize = 64 * 1024; const READ_LARGE_MAX_BUFS: usize = 2; fn grow_read_buf(chunk: &mut WipedVec, n: usize) { if n == chunk.len() && chunk.len() < READ { wipe_bytes(chunk); **chunk = vec![0u8; READ]; } } fn take_read_buf() -> WipedVec { take_read_sized(UPSTREAM_READ) }
    fn take_read_sized(len: usize) -> WipedVec { WipedVec(READ_STASH.try_with(|c| { let mut p = c.borrow_mut(); let at = p.iter().position(|b| b.len() == len)?; Some(p.swap_remove(at)) }).ok().flatten().unwrap_or_else(|| vec![0u8; len])) }
    /// Wipes the `hwm` bytes reads touched (the rest is still zero), then stashes an exact 4 or 64 KiB buffer.
    fn return_read_buf(mut buf: Vec<u8>, hwm: usize) { let len = buf.len(); wipe_bytes(&mut buf[..hwm.min(len)]); let max = match len { UPSTREAM_READ => READ_STASH_MAX_BUFS, READ_LARGE => READ_LARGE_MAX_BUFS, _ => 0 }; if buf.capacity() == len { let _ = READ_STASH.try_with(|c| { let mut p = c.borrow_mut(); if p.iter().filter(|b| b.len() == len).count() < max { p.push(buf); } }); } }
    fn shift_wiped(out: &mut Vec<u8>, off: usize) { if off >= out.len() { clear_wiped(out); } else if off > 0 { let end = out.len(); let rest = end - off; busbar_plugin_sdk::secure::shift_front(out, off, end); wipe_bytes(&mut out[rest..]); out.truncate(rest); } }
    fn note_worker_activity() { let _ = WORKER_ACTIVITY.try_with(|c| c.set(c.get().wrapping_add(1))); }
    /// Boot teardown: frees this thread's cached blocks and the process-wide shared ones.
    pub fn flush_all() { busbar_plugin_sdk::host_side::BufQueues::flush_local(); busbar_plugin_sdk::host_side::BufQueues::flush_shared(); }
    /// Drops clean, immutable, boot-only executable/RO pages of the running binary on Linux (no-op elsewhere).
    pub fn release_boot_pages() -> usize { busbar_plugin_sdk::ffi::os::release_boot_pages() }
    fn flush_leases() { let _ = WORKER_LEASE.try_with(|c| c.borrow_mut().flush()); let _ = PEER_LEASE.try_with(|c| c.borrow_mut().flush()); }
    // Releasing idle sessions returns buffers to worker caches; flush those caches last.
    fn release_worker_idle() { let _ = UPSTREAM_CACHE.try_with(|c| { let mut cache = c.borrow_mut(); cache.evict_expired(Instant::now()); for (_, list) in &mut cache.buckets { for (up, _) in list { up.release_idle_bufs(); } } }); crate::needs::conn::sweep_all_idle(); flush_leases(); let _ = BODY_STASH.try_with(|c| c.borrow_mut().clear()); let _ = READ_STASH.try_with(|c| c.borrow_mut().clear()); busbar_plugin_sdk::host_side::BufQueues::flush_local(); }
    #[derive(Debug)] struct PeerBucket { bytes: AtomicUsize, conns: AtomicUsize }
    #[derive(Clone, Debug)] enum PeerCounter { Exact(Arc<AtomicUsize>), Bucket(&'static PeerBucket) }
    impl PeerCounter { fn counter(&self) -> &AtomicUsize { match self { Self::Exact(a) => a, Self::Bucket(b) => &b.bytes } } fn same(&self, other: &Self) -> bool { std::ptr::eq(self.counter(), other.counter()) } fn try_charge(&self, add: usize, cap: usize) -> bool { add == 0 || self.counter().fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| c.checked_add(add).filter(|&n| n <= cap)).is_ok() } fn release(&self, sub: usize) { if sub > 0 { self.counter().fetch_sub(sub, Ordering::AcqRel); } } }
    fn charge_peer(peer: &PeerCounter, add: usize, cap: usize) -> bool { if add == 0 { return true; } PEER_LEASE.try_with(|cell| { let mut l = cell.borrow_mut(); l.align(peer); if add <= l.avail { l.avail -= add; return true; }; if add <= PEER_LEASE_BYTES && peer.try_charge(PEER_LEASE_BYTES - l.avail, cap) { if l.peer.is_none() { l.peer = Some(peer.clone()); PEER_LEASES.fetch_add(1, Ordering::AcqRel); } l.avail = PEER_LEASE_BYTES - add; return true; } let ok = peer.try_charge(add - l.avail, cap); if ok { l.avail = 0; } ok }).unwrap_or_else(|_| peer.try_charge(add, cap)) }
    fn release_peer(peer: &PeerCounter, bytes: usize) { if bytes == 0 { return; } let excess = PEER_LEASE.try_with(|cell| { let mut l = cell.borrow_mut(); if l.peer.as_ref().is_some_and(|p| p.same(peer)) { let keep = PEER_LEASE_BYTES.saturating_sub(l.avail).min(bytes); l.avail += keep; bytes - keep } else { bytes } }).unwrap_or(bytes); peer.release(excess); }
    /// The source a peer address holds body bytes as: an IPv4 address, or an IPv6 address's /64.
    fn peer_key(ip: std::net::IpAddr) -> u128 { match ip.to_canonical() { std::net::IpAddr::V4(v4) => u128::from(v4.to_bits()), std::net::IpAddr::V6(v6) => v6.to_bits() & !u128::from(u64::MAX) } }
    fn peer_fallback(key: u128) -> &'static PeerBucket { let (s0, s1) = *PEER_SEED; let x = ((key as u64) ^ s0).wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ (((key >> 64) as u64) ^ s1).wrapping_mul(0x94d0_49bb_1331_11eb).rotate_left(31); &PEER_FALLBACK[(((x ^ (x >> 30)).wrapping_mul(0x94d0_49bb_1331_11eb) >> 32) as usize) & (PEER_FALLBACK_SLOTS - 1)] }
    static PEER_BODY: LazyLock<Mutex<BTreeMap<u128, Weak<AtomicUsize>>>> = LazyLock::new(Mutex::default);
    static PEER_FALLBACK: [PeerBucket; PEER_FALLBACK_SLOTS] = [const { PeerBucket { bytes: AtomicUsize::new(0), conns: AtomicUsize::new(0) } }; PEER_FALLBACK_SLOTS];
    static PEER_SEED: LazyLock<(u64, u64)> = LazyLock::new(|| (busbar_crypto::u64().unwrap_or(0x9e37_79b9_7f4a_7c15), busbar_crypto::u64().unwrap_or(0xbf58_476d_1ce4_e5b9)));
    /// Charges `add` bytes using a 1 MiB per-worker lease carved from the non-admin reserve; admin (`reserve == 0`) charges directly.
    fn charge_budget(budget: &'static BodyBudget, reserve: usize, add: usize) -> bool {
        if add == 0 { return true; }
        if reserve == 0 || budget.cap.saturating_sub(reserve) < WORKER_LEASE_BYTES { return budget.try_charge(add, reserve); }
        WORKER_LEASE.try_with(|cell| {
            let mut l = cell.borrow_mut();
            l.align(budget, reserve);
            if add <= l.avail { l.avail -= add; return true; }
            if add <= WORKER_LEASE_BYTES && budget.try_charge(WORKER_LEASE_BYTES - l.avail, reserve) { (l.budget, l.reserve, l.avail) = (Some(budget), reserve, WORKER_LEASE_BYTES - add); return true; }
            let ok = budget.try_charge(add - l.avail, reserve);
            if ok { l.avail = 0; }
            ok
        }).unwrap_or_else(|_| budget.try_charge(add, reserve))
    }
    /// Releases `bytes` back to the worker lease (up to 1 MiB) or directly to `budget` for admin / overflow.
    fn release_budget(budget: &'static BodyBudget, reserve: usize, bytes: usize) {
        if bytes == 0 { return; }
        if reserve == 0 || budget.cap.saturating_sub(reserve) < WORKER_LEASE_BYTES { return budget.release(bytes); }
        let excess = WORKER_LEASE.try_with(|cell| { let mut l = cell.borrow_mut(); if l.budget.is_some_and(|b| std::ptr::eq(b, budget)) && l.reserve == reserve { let keep = WORKER_LEASE_BYTES.saturating_sub(l.avail).min(bytes); l.avail += keep; bytes - keep } else { bytes } }).unwrap_or(bytes);
        budget.release(excess);
    }
    /// Resolves a peer's shared atomic body counter once per connection (bounded table with seeded-hash fallback).
    fn peer_counter(ip: std::net::IpAddr) -> PeerCounter {
        let key = peer_key(ip); let slot = peer_fallback(key);
        let mut held = PEER_BODY.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(arc) = held.get(&key).and_then(Weak::upgrade) { return PeerCounter::Exact(arc); }
        if slot.conns.load(Ordering::Acquire) > 0 || slot.bytes.load(Ordering::Acquire) > 0 { slot.conns.fetch_add(1, Ordering::AcqRel); return PeerCounter::Bucket(slot); }
        if held.len() >= PEER_TABLE_MAX { held.retain(|_, w| w.strong_count() > 0); if held.len() >= PEER_TABLE_MAX { slot.conns.fetch_add(1, Ordering::AcqRel); return PeerCounter::Bucket(slot); } }
        let arc = Arc::new(AtomicUsize::new(0)); held.insert(key, Arc::downgrade(&arc)); PeerCounter::Exact(arc)
    }
}

thread_local! {
    static WORKER_LEASE: RefCell<WorkerLease> = const { RefCell::new(WorkerLease { budget: None, reserve: 0, avail: 0 }) };
    static PEER_LEASE: RefCell<PeerLease> = const { RefCell::new(PeerLease { peer: None, avail: 0 }) };
    static BODY_STASH: RefCell<BodyStash> = const { RefCell::new(BodyStash { bufs: Vec::new(), bytes: 0 }) };
    static READ_STASH: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static WORKER_ACTIVITY: Cell<u64> = const { Cell::new(0) };
}

/// RAII charge against a [`BodyBudget`], released automatically on drop, reset, drain, or recycle.
#[derive(Debug, Default)]
pub struct BodyCharge {
    budget: Option<&'static BodyBudget>,
    reserve: usize,
    bytes: usize,
    // Per-source body key (IPv4 address or IPv6 /64) for per-source budget isolation.
    peer: Option<PeerCounter>,
}

impl BodyCharge {
    impl_one! {
        fn charge(&mut self, budget: &'static BodyBudget, reserve: usize, add: usize, peer: Option<(&PeerCounter, usize)>) -> bool { if add == 0 { return true; }; if peer.is_some_and(|(p, cap)| !charge_peer(p, add, cap.saturating_add(PEER_LEASES.load(Ordering::Acquire) * PEER_LEASE_BYTES).max(PEER_BODY_MAX))) { return false; }; if !charge_budget(budget, reserve, add) { if let Some((p, _)) = peer { release_peer(p, add); } return false; } match peer { Some((p, _)) => if self.peer.as_ref().is_none_or(|c| !c.same(p)) { self.peer = Some(p.clone()); }, None => self.peer = None } (self.budget, self.reserve) = (Some(budget), reserve); self.bytes = self.bytes.saturating_add(add); true }
        fn release(&mut self) { let bytes = std::mem::take(&mut self.bytes); if bytes > 0 { if let Some(p) = &self.peer { release_peer(p, bytes); }; if let Some(b) = self.budget { release_budget(b, self.reserve, bytes); } } }
    }
}

impl Drop for BodyCharge {
    impl_one! { fn drop(&mut self) { self.release(); } }
}

/// One request the transport framed, read to its end.
#[derive(Debug, Default)]
pub struct Request {
    pub stream: u64,
    /// The head's records (H_METHOD, H_PATH, H_AUTHORITY?, PAIR*), as the transport wrote them.
    pub head: Vec<u8>,
    pub body: Vec<u8>,
    /// The body passed the listener's request body cap ([`BODY_MAX`] by default): it was not kept (answered 413).
    pub over: bool,
    /// The process-wide [`BodyBudget`] was exhausted, or the request's source or connection already held all it may:
    /// the body was not kept (answered 503).
    pub budget_exhausted: bool,
    /// The connection's peer address.
    pub peer: Option<std::net::IpAddr>,
    /// The client's leaf TLS certificate DER bytes when mTLS authenticated the connection.
    pub tls_peer_cert: Option<Arc<[u8]>>,
    /// RAII charge held against the process-wide [`BodyBudget`] for `body`.
    pub budget_charge: BodyCharge,
}

impl_one! {
    #[derive(Default)] struct WipedVec(Vec<u8>);
    /// A request whose head and body are wiped as it drops.
    #[derive(Default)] pub struct WipedRequest(Request);
    impl std::ops::Deref for WipedVec { type Target = Vec<u8>; fn deref(&self) -> &Vec<u8> { &self.0 } }
    impl std::ops::DerefMut for WipedVec { fn deref_mut(&mut self) -> &mut Vec<u8> { &mut self.0 } }
    impl Drop for WipedVec { fn drop(&mut self) { wipe_bytes(&mut self.0); } }
    impl From<Request> for WipedRequest { fn from(r: Request) -> Self { Self(r) } }
    impl std::ops::Deref for WipedRequest { type Target = Request; fn deref(&self) -> &Request { &self.0 } }
    impl WipedRequest { fn clear(&mut self) { clear_wiped(&mut self.0.head); if self.0.body.capacity() != 0 { return_body_buf(std::mem::take(&mut self.0.body)); } } }
    impl Drop for WipedRequest { fn drop(&mut self) { self.clear(); } }
}

/// Where the engine writes one request's answer: the request's stream of the accepted connection.
pub trait Respond {
    /// Frames `pieces` of the answer (see [`Session::emit`]). [`Respond::flush`] writes what is still unsent; some or
    /// all of the bytes may go out before it.
    fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String>;
    /// Writes what was framed.
    fn flush(&mut self) -> impl Future<Output = Result<(), String>>;
    /// The answer cannot be finished: the connection ends once what was framed is written, or, where other streams
    /// share it (HTTP/2), this answer's stream alone is reset.
    fn cut(&mut self);
    impl_one! {
        /// The answer waited `upstream` on an upstream round trip (from the dial to the upstream's head):
        /// `Server-Timing` states busbar's own time without it. Ignored by default.
        fn waited(&mut self, upstream: Duration) { let _ = upstream; }
        /// The answer's 101 was flushed: the connection now carries the message session the listener's transport
        /// upgraded it to (true), or it carries none (false, the default).
        fn upgrade(&mut self) -> bool { false }
        /// The caller's next message on an upgraded connection ([`Msg::Gone`] where there is none).
        fn message(&mut self) -> impl Future<Output = Msg> { std::future::ready(Msg::Gone) }
        /// Whether framed wire bytes are waiting for [`Respond::flush`].
        fn has_pending(&self) -> bool { true }
        /// Whether the caller has left, as far as its connection shows with nothing written to it.
        fn is_gone(&self) -> bool { false }
        /// Core ends the connection itself, for `reason` (CR_*): the transport writes its goodbye (E_CLOSE).
        fn close(&mut self, reason: u32) { let _ = reason; self.cut(); }
        /// Effective security response headers policy `(hsts_if_tls, nosniff)` for inline stamping.
        fn security_policy(&self) -> (Option<&str>, bool) { (None, false) }
        /// Frames `pieces`; skips `with_stamped_head` when `head_stamped` is already true.
        fn emit_stamped(&mut self, pieces: u32, arg: u32, parts: &[&[u8]], head_stamped: bool) -> Result<(), String> { let _ = head_stamped; self.emit(pieces, arg, parts) }
        /// Resolves once the client disconnects or resets this stream (never resolves by default).
        fn cancelled(&mut self) -> impl Future<Output = ()> { std::future::pending() }
    }
}

/// What the caller's side of an upgraded connection did, as the relay is told it.
#[derive(Debug)]
pub enum Msg {
    /// One piece of a message: MSG_TEXT or MSG_BINARY on every piece, MSG_FIN on its last.
    Message { flags: u32, bytes: SecureVec },
    /// The caller closed in order.
    Closed,
    /// The caller is gone without closing.
    Gone,
    /// The node drains: the session ends as a restart.
    Draining,
}
impl_one! { impl Eq for Msg {} impl PartialEq for Msg { fn eq(&self, o: &Self) -> bool { match (self, o) { (Self::Message { flags: a, bytes: x }, Self::Message { flags: b, bytes: y }) => a == b && x.as_slice() == y.as_slice(), (Self::Closed, Self::Closed) | (Self::Gone, Self::Gone) | (Self::Draining, Self::Draining) => true, _ => false } } } }

/// The engine's side of a request.
pub trait Exchange: Send + Sync + 'static {
    /// Whether a multiplexed request is dropped where it stands once its caller reset it or left. An exchange whose
    /// requests must finish what they began says `false`: they run on, as on HTTP/1, and what they answer is lost.
    const DROPPED_WITH_CALLER: bool = true;
    fn serve<R: Respond>(&self, request: &Request, out: &mut R) -> impl Future<Output = ()>;

    /// This worker has served nothing for a while: what it keeps between requests may go.
    fn idle(&self) {}
}

/// What a listener terminates TLS with: the server config's acceptor and the bound its handshake must finish in.
#[derive(Clone)]
pub struct Tls {
    acceptor: TlsAcceptor,
    handshake: Duration,
}

impl Tls {
    impl_one! {
        /// Terminates TLS with `config`; a handshake past `handshake` is dropped.
        pub fn new(config: Arc<rustls::ServerConfig>, handshake: Duration) -> Self { Self { acceptor: TlsAcceptor::from(config), handshake, } }
    }
}

impl std::fmt::Debug for Tls {
    impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Tls(..)") } }
}

/// Standard security response headers (`telemetry.response_headers`: HSTS over TLS, `nosniff`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityHeaders {
    /// Pre-formatted `Strict-Transport-Security` value; `None` when disabled.
    pub hsts: Option<Arc<str>>,
    /// Whether to stamp `X-Content-Type-Options: nosniff`.
    pub nosniff: bool,
}

impl Default for SecurityHeaders {
    impl_one! { fn default() -> Self { Self { hsts: Some(Arc::from("max-age=31536000")), nosniff: true, } } }
}

impl_one! {
    static NOSNIFF_REC: LazyLock<Box<[u8]>> = LazyLock::new(|| { let mut r = Reply::new(); let _ = r.put_pair(g::PAIR, "x-content-type-options", b"nosniff"); r.as_bytes().into() });
    #[derive(Clone, Default)] struct PreparedSecurity { hsts_val: Option<Arc<str>>, hsts_rec: Option<Arc<[u8]>>, nosniff: bool }
    impl PreparedSecurity { fn new(policy: &SecurityHeaders) -> Self { Self { hsts_val: policy.hsts.clone(), hsts_rec: policy.hsts.as_deref().map(|v| { let mut r = Reply::new(); let _ = r.put_pair(g::PAIR, "strict-transport-security", v.as_bytes()); Arc::<[u8]>::from(r.as_bytes()) }), nosniff: policy.nosniff } } }
    fn stamp_flags(head: &[u8], want_hsts: bool, want_nosniff: bool) -> (bool, bool) {
        if !want_hsts && !want_nosniff { return (false, false); }
        let (mut has_hsts, mut has_nosniff) = (false, false);
        for rec in Records::new(head).flatten() {
            if rec.tag == g::H_STATUS && rec.pod::<U32Rec>().is_ok_and(|c| c.value == 101) { return (false, false); }
            if rec.tag == g::PAIR { if let Ok((name, _)) = rec.pair() { has_hsts |= name.eq_ignore_ascii_case("strict-transport-security"); has_nosniff |= name.eq_ignore_ascii_case("x-content-type-options"); } }
        }
        (want_hsts && !has_hsts, want_nosniff && !has_nosniff)
    }
}

/// Per-listener connection resource limits carried into accepted sessions.
#[derive(Clone, Debug)]
struct ConnLimits {
    max_body: usize,
    read_timeout: Duration,
    write_timeout: Duration,
    body_budget: &'static BodyBudget,
    budget_reserve: usize,
}

impl Default for ConnLimits {
    impl_one! { fn default() -> Self { Self { max_body: BODY_MAX, read_timeout: READ_TIMEOUT_DEFAULT, write_timeout: Duration::from_secs(300), body_budget: global_body_budget(), budget_reserve: 0, } } }
}

/// A bound listener: its one socket, worker target count, and the transport its sessions begin on.
#[derive(Debug)]
pub struct Listener {
    addr: SocketAddr,
    transport: Arc<Transport>,
    upgrades: Arc<[(String, Arc<Transport>)]>,
    sockets: Vec<std::net::TcpListener>,
    workers: usize,
    tls: Option<Tls>,
    gate: Arc<Gate>,
    security: SecurityHeaders,
    limits: ConnLimits,
}

impl Listener {
    impl_one! {
        /// Registers transports that can adopt upgraded connections by `D_UPGRADE_WORD`.
        #[must_use]
        pub fn with_upgrades(mut self, upgrades: Vec<(String, Arc<Transport>)>) -> Self { self.upgrades = upgrades.into(); self }
        /// Sets the security response header policy stamped on answers from this listener.
        #[must_use]
        pub fn with_security_headers(mut self, security: SecurityHeaders) -> Self { self.security = security; self }
        /// Sets the per-request/connection body cap (`limits.request_body_max_bytes`, default [`BODY_MAX`]).
        #[must_use]
        pub fn with_max_body(mut self, max_body: usize) -> Self { if max_body > 0 { self.limits.max_body = max_body; } self }
        /// Sets the first-header, HTTP/2 idle, and inter-piece read timeout (`limits.request_body_read_timeout_secs`).
        #[must_use]
        pub fn with_read_timeout(mut self, timeout: Duration) -> Self { if !timeout.is_zero() { self.limits.read_timeout = timeout; } self }
        /// One absolute deadline per client output batch, including its final flush.
        #[must_use]
        pub fn with_write_timeout(mut self, timeout: Duration) -> Self { self.limits.write_timeout = timeout; self }
        /// Reserves `reserve` bytes of the process-wide body budget for higher-priority listeners.
        #[must_use]
        pub fn with_body_budget_reserve(mut self, reserve: usize) -> Self { self.limits.budget_reserve = reserve; self }
        /// Takes a 1/`n` share of the connection cap, for `n` listeners in one process; no cap stays no cap.
        #[must_use]
        pub fn with_gate_share(mut self, n: usize) -> Self { if let Some(gate) = Arc::get_mut(&mut self.gate).filter(|g| g.max != usize::MAX) { gate.max = (gate.max / n.max(1)).max(1); } self }
        /// The address it is bound to.
        pub fn addr(&self) -> SocketAddr { self.addr }
    }
}

/// The one linked transport that declares listener slot `slot` (D_LISTENER_SLOT): exactly one must.
pub fn supplier<'a>(images: &'a [Image], slot: &str) -> Result<&'a Image, Refusal> {
    let mut found = images
        .iter()
        .filter(|image| image.listener_slots().iter().any(|s| &**s == slot));
    match (found.next(), found.next()) {
        (Some(image), None) => Ok(image),
        (None, _) => Err(Refusal::new(
            BOOT_FATAL,
            format!("no linked transport serves the `{slot}` listener"),
        )),
        (Some(_), Some(_)) => Err(Refusal::new(
            BOOT_FATAL,
            format!("more than one linked transport offers the `{slot}` listener"),
        )),
    }
}

/// Binds `text` (`host:port`) once, for `transport`'s sessions: the accept thread hands connections to the workers.
pub fn bind(
    text: &str,
    transport: Arc<Transport>,
    workers: usize,
    tls: Option<Tls>,
) -> Result<Listener, Refusal> {
    let refuse = |why: String| {
        Refusal::new(
            BOOT_FATAL,
            format!("cannot bind listen address '{text}': {why}"),
        )
    };
    let addrs = text.to_socket_addrs().map_err(|e| refuse(e.to_string()))?;
    let target_workers = if cfg!(unix) { workers.max(1) } else { 1 };
    // As `TcpListener::bind` does: the first address that binds, else the last one's error.
    let mut bound = Err("it names no address".to_owned());
    for addr in addrs {
        bound = socket(addr).map_err(|e| e.to_string());
        if bound.is_ok() {
            break;
        }
    }
    let bound = bound.map_err(refuse)?;
    let addr = bound.local_addr().map_err(|e| refuse(e.to_string()))?;
    Ok(Listener {
        addr,
        transport,
        upgrades: Arc::from([]),
        sockets: vec![bound],
        workers: target_workers,
        tls,
        gate: Arc::new(Gate::default()),
        security: SecurityHeaders::default(),
        limits: ConnLimits::default(),
    })
}

fn socket(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

/// The serving workers.
#[derive(Debug)]
pub struct Running {
    accept_stop: Option<watch::Sender<bool>>,
    listeners_open: Option<Arc<std::sync::atomic::AtomicUsize>>,
    stops: Vec<watch::Sender<bool>>,
    threads: Vec<JoinHandle<()>>,
}

impl Running {
    /// Stops accepting new connections and waits for accept loops to exit.
    pub fn stop_accepting(&mut self) {
        if let Some(accept_stop) = self.accept_stop.take() {
            let _ = accept_stop.send(true);
            if let Some(open) = self.listeners_open.take() {
                let deadline = Instant::now() + Duration::from_secs(5);
                while open.load(std::sync::atomic::Ordering::Acquire) > 0
                    && Instant::now() < deadline
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
    }

    impl_one! {
        /// Combines two running worker groups so [`Self::stop`] stops and joins both.
        pub fn merge(mut self, mut other: Self) -> Self { self.stops.append(&mut other.stops); self.threads.append(&mut other.threads); self }
        /// Stops every worker: closes all listening sockets first, then drains open sessions/requests.
        pub fn stop(mut self) { self.stop_accepting(); for stop in self.stops { let _ = stop.send(true); } for thread in self.threads { let _ = thread.join(); } }
    }
}

type Upgrades = Arc<[(String, Arc<Transport>)]>;
type Share = Vec<(std::net::TcpListener, Door)>;
const HANDOFF_CAP: usize = 512;

impl_one! {
    #[derive(Clone)] struct LocalStop { flag: Rc<Cell<bool>>, notify: Rc<Notify> }
    impl LocalStop { fn new() -> Self { Self { flag: Rc::new(Cell::new(false)), notify: Rc::new(Notify::new()) } } fn is_stopped(&self) -> bool { self.flag.get() } fn trigger(&self) { self.flag.set(true); self.notify.notify_waiters(); } async fn wait(&self) { let notified = self.notify.notified(); tokio::pin!(notified); notified.as_mut().enable(); if self.flag.get() { return; } notified.await; } }
}

impl_one! {
    struct CountDrop(Arc<[AtomicUsize]>, usize);
    impl Drop for CountDrop { fn drop(&mut self) { self.0[self.1].fetch_sub(1, Ordering::Relaxed); } }
    struct Accepted { stream: std::net::TcpStream, peer: SocketAddr, accepted_at: Instant, door: Door, slot: Slot, count_guard: Option<CountDrop> }
}

impl_one! {
    /// Starts the workers: single-worker listeners accept directly; multi-worker listeners accept on a dedicated
    /// `busbar-accept` thread and hand off raw sockets to the least-active worker's `LocalSet` (`TcpStream::from_std`).
    pub fn serve<E: Exchange>(listeners: Vec<Listener>, exchange: Arc<E>) -> Result<Running, Refusal> { serve_named(listeners, exchange, "busbar-worker") }
    /// Like [`serve`], naming worker threads `{prefix}-{n}` (e.g. `busbar-admin-0` for the admin listener).
    pub fn serve_named<E: Exchange>(listeners: Vec<Listener>, exchange: Arc<E>, prefix: &str) -> Result<Running, Refusal> { let workers = listeners.iter().map(|l| l.workers).max().unwrap_or(0); let mut doors: Share = Vec::with_capacity(listeners.len()); for listener in listeners { let door = Door { transport: listener.transport, upgrades: listener.upgrades, tls: listener.tls, gate: listener.gate, security: PreparedSecurity::new(&listener.security), limits: listener.limits }; for socket in listener.sockets { doors.push((socket, door.clone())); } } let ((accept_stop, accept_stopped), (stop, stopped), listeners_open) = (watch::channel(false), watch::channel(false), Arc::new(AtomicUsize::new(workers))); let (mut threads, (ready_tx, ready_rx)) = (Vec::with_capacity(workers + 1), std::sync::mpsc::channel()); let abort = |threads: Vec<JoinHandle<()>>| { let _ = (accept_stop.send(true), stop.send(true)); threads.into_iter().for_each(|t| { let _ = t.join(); }); }; if workers > 1 { let active_counts: Arc<[AtomicUsize]> = (0..workers).map(|_| AtomicUsize::new(0)).collect(); let mut txs = Vec::with_capacity(workers); for n in 0..workers { let (tx, rx) = tokio::sync::mpsc::channel::<Accepted>(HANDOFF_CAP); txs.push(tx); let (ex, s, o, rtx) = (Arc::clone(&exchange), stopped.clone(), Arc::clone(&listeners_open), ready_tx.clone()); match std::thread::Builder::new().name(format!("{prefix}-{n}")).spawn(move || worker_handoff(rx, ex, s, o, rtx)) { Ok(t) => threads.push(t), Err(e) => { drop(txs); abort(threads); return Err(Refusal::new(BOOT_FATAL, format!("cannot start a worker: {e}"))); } } } let accept_tx = ready_tx.clone(); match std::thread::Builder::new().name("busbar-accept".into()).spawn(move || accept_driver(doors, txs, active_counts, accept_stopped, accept_tx)) { Ok(t) => threads.push(t), Err(e) => { abort(threads); return Err(Refusal::new(BOOT_FATAL, format!("cannot start accept thread: {e}"))); } } drop(ready_tx); if let Err(why) = collect_worker_ready(workers + 1, &ready_rx) { abort(threads); return Err(Refusal::new(BOOT_FATAL, why)); } return Ok(Running { accept_stop: Some(accept_stop), listeners_open: Some(listeners_open), stops: vec![stop], threads }); }; if workers > 0 { let (ex, a_s, s, o, tx) = (Arc::clone(&exchange), accept_stopped, stopped, Arc::clone(&listeners_open), ready_tx.clone()); match std::thread::Builder::new().name(format!("{prefix}-0")).spawn(move || worker(doors, ex, a_s, s, o, tx)) { Ok(t) => threads.push(t), Err(e) => { abort(threads); return Err(Refusal::new(BOOT_FATAL, format!("cannot start a worker: {e}"))); } } } drop(ready_tx); if let Err(why) = collect_worker_ready(workers, &ready_rx) { abort(threads); return Err(Refusal::new(BOOT_FATAL, why)); } Ok(Running { accept_stop: Some(accept_stop), listeners_open: Some(listeners_open), stops: vec![stop], threads }) }
}

impl_one! {
    fn collect_worker_ready(workers: usize, ready_rx: &std::sync::mpsc::Receiver<Result<(), String>>) -> Result<(), String> { for _ in 0..workers { match ready_rx.recv() { Ok(Ok(())) => {} Ok(Err(why)) => return Err(why), Err(_) => return Err("worker stopped before confirming listener readiness".into()) } } Ok(()) }
}

/// A background task the node runs off the data path (the health probers): one thread `name` with its own
/// current-thread runtime, every future `tasks` makes there run on it until the stop.
pub fn background<F>(name: &str, tasks: F) -> Result<Running, Refusal>
where
    F: FnOnce() -> Vec<std::pin::Pin<Box<dyn Future<Output = ()>>>> + Send + 'static,
{
    let (stop, mut stopped) = watch::channel(false);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let label = name.to_owned();
    let thread = std::thread::Builder::new()
        .name(label.clone())
        .spawn(move || {
            let Ok(runtime) = crate::rt::current_thread().map_err(|e| {
                let _ = ready_tx.send(Err(format!("cannot start {label} runtime: {e}")));
            }) else {
                return;
            };
            tokio::task::LocalSet::new().block_on(&runtime, async move {
                let mut rxs = Vec::new();
                for mut task in tasks() {
                    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                    rxs.push(rx);
                    tokio::task::spawn_local(async move {
                        let mut tx = Some(tx);
                        std::future::poll_fn(|cx| {
                            let out = task.as_mut().poll(cx);
                            if let Some(t) = tx.take() {
                                let _ = t.send(());
                            }
                            out
                        })
                        .await;
                    });
                }
                for rx in rxs {
                    if rx.await.is_err() {
                        let _ = ready_tx
                            .send(Err(format!("{label} task failed before startup completed")));
                        return;
                    }
                }
                let _ = ready_tx.send(Ok(()));
                let _ = stopped.wait_for(|stop| *stop).await;
            });
        })
        .map_err(|e| Refusal::new(BOOT_FATAL, format!("cannot start {name}: {e}")))?;
    if let Err(why) = collect_worker_ready(1, &ready_rx) {
        let _ = stop.send(true);
        let _ = thread.join();
        return Err(Refusal::new(BOOT_FATAL, why));
    }
    Ok(Running {
        accept_stop: None,
        listeners_open: None,
        stops: vec![stop],
        threads: vec![thread],
    })
}

/// `task` run to its end on a runtime of its own, before anything is served (boot's one-off store reads).
pub fn complete<T>(task: impl Future<Output = T>) -> Result<T, Refusal> {
    let runtime = crate::rt::current_thread()
        .map_err(|e| Refusal::new(BOOT_FATAL, format!("cannot start a boot runtime: {e}")))?;
    Ok(runtime.block_on(task))
}

/// Waits `due` on the running task's runtime.
pub async fn sleep(due: Duration) {
    tokio::time::sleep(due).await;
}

/// `task`'s output, unless `due` passes first (the task is then dropped).
pub async fn within<T>(due: Duration, task: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(due, task).await.ok()
}

impl_one! {
    struct ConnGuard { active: Rc<Cell<usize>>, drained: Rc<Notify> }
    // The last close returns the body leases only; pooled buffers and idle upstreams wait for `spawn_idle_reaper`.
    impl Drop for ConnGuard { fn drop(&mut self) { let next = self.active.get().saturating_sub(1); self.active.set(next); if next == 0 { flush_leases(); self.drained.notify_waiters(); } } }
    fn spawn_stop_mirror(mut stopped: watch::Receiver<bool>, local_stop: LocalStop) -> tokio::sync::oneshot::Receiver<()> { let (done_tx, done_rx) = tokio::sync::oneshot::channel(); tokio::task::spawn_local(async move { let _ = stopped.wait_for(|s| *s).await; local_stop.trigger(); let _ = done_tx.send(()); }); done_rx }
    fn spawn_idle_reaper<E: Exchange>(local_stop: LocalStop, exchange: Arc<E>) -> tokio::task::JoinHandle<()> { tokio::task::spawn_local(async move { let (mut last, mut idle_ticks, mut tick) = (WORKER_ACTIVITY.with(Cell::get), 0u8, tokio::time::interval(WORKER_IDLE_REAP)); tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay); tick.tick().await; loop { tokio::select! { biased; () = local_stop.wait() => return, _ = tick.tick() => { let cur = WORKER_ACTIVITY.with(Cell::get); if cur == last { idle_ticks = idle_ticks.saturating_add(1); release_worker_idle(); exchange.idle(); if idle_ticks == 2 { busbar_plugin_sdk::host_side::BufQueues::flush_shared(); } } else { last = cur; idle_ticks = 0; } } } } }) }
}

impl_one! {
    fn accept_driver(doors: Share, txs: Vec<tokio::sync::mpsc::Sender<Accepted>>, active_counts: Arc<[AtomicUsize]>, mut accept_stopped: watch::Receiver<bool>, ready: std::sync::mpsc::Sender<Result<(), String>>) { let Ok(runtime) = crate::rt::current_thread().map_err(|e| { let _ = ready.send(Err(format!("cannot start accept runtime: {e}"))); }) else { return; }; tokio::task::LocalSet::new().block_on(&runtime, async move { let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::with_capacity(doors.len()); for (socket, door) in doors { let Ok(listener) = TcpListener::from_std(socket).map_err(|e| { let _ = ready.send(Err(format!("cannot register listener socket: {e}"))); }) else { for h in handles { h.abort(); let _ = h.await; } return; }; handles.push(tokio::task::spawn_local(accept_handoff(listener, door, txs.clone(), Arc::clone(&active_counts), accept_stopped.clone()))); } drop(txs); let _ = ready.send(Ok(())); let _ = accept_stopped.wait_for(|s| *s).await; for h in handles { h.abort(); let _ = h.await; } }); }
    async fn accept_handoff(listener: TcpListener, door: Door, txs: Vec<tokio::sync::mpsc::Sender<Accepted>>, active_counts: Arc<[AtomicUsize]>, mut accept_stopped: watch::Receiver<bool>) { let (n_workers, mut rr, mut backoff, mut told) = (txs.len(), 0usize, Duration::ZERO, None); loop { let res = tokio::select! { biased; _ = accept_stopped.wait_for(|s| *s) => return, res = listener.accept() => res }; match res { Ok((stream, peer)) => { let Some(slot) = Slot::take(&door.gate) else { LISTENER_REFUSED.fetch_add(1, Ordering::AcqRel); drop(stream); backoff = (backoff * 2).clamp(BACKOFF_FIRST, BACKOFF_CAP); let at = listener.local_addr().map(|a| a.to_string()).unwrap_or_default(); crate::console(2, format_args!(" WARN busbar: listen: a connection past the listener's cap was closed unanswered; accepting again after the backoff listen={at} peer={peer} max_conns={} backoff_ms={}", door.gate.max, backoff.as_millis())); tokio::select! { biased; _ = accept_stopped.wait_for(|s| *s) => return, () = tokio::time::sleep(backoff) => {} } continue; }; backoff = Duration::ZERO; let Ok(stream) = stream.into_std() else { continue; }; let (mut best, mut best_load) = (rr % n_workers, active_counts[rr % n_workers].load(Ordering::Relaxed)); for step in 1..n_workers { let idx = (rr + step) % n_workers; let load = active_counts[idx].load(Ordering::Relaxed); if load < best_load { best = idx; best_load = load; } } rr = rr.wrapping_add(1); let mut pending = Some(Accepted { stream, peer, accepted_at: cached_now(), door: door.clone(), slot, count_guard: None }); for step in 0..n_workers { let Some(mut acc) = pending.take() else { break }; let idx = (best + step) % n_workers; active_counts[idx].fetch_add(1, Ordering::Relaxed); acc.count_guard = Some(CountDrop(Arc::clone(&active_counts), idx)); match txs[idx].try_send(acc) { Ok(()) => break, Err(tokio::sync::mpsc::error::TrySendError::Full(mut back)) => { back.count_guard = None; pending = Some(back); } Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return } }; if let Some(mut acc) = pending { active_counts[best].fetch_add(1, Ordering::Relaxed); acc.count_guard = Some(CountDrop(Arc::clone(&active_counts), best)); tokio::select! { biased; _ = accept_stopped.wait_for(|s| *s) => return, res = txs[best].send(acc) => if res.is_err() { return; } } } } Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {} Err(e) => { accept_failed(&listener, &e, &mut told); backoff = (backoff * 2).clamp(BACKOFF_FIRST, BACKOFF_CAP); tokio::select! { biased; _ = accept_stopped.wait_for(|s| *s) => return, () = tokio::time::sleep(backoff) => {} } } } } }
    fn worker_handoff<E: Exchange>(mut rx: tokio::sync::mpsc::Receiver<Accepted>, exchange: Arc<E>, stopped: watch::Receiver<bool>, listeners_open: Arc<AtomicUsize>, ready: std::sync::mpsc::Sender<Result<(), String>>) { let mut ready = Some(ready); let Ok(runtime) = crate::rt::current_thread().map_err(|e| { listeners_open.fetch_sub(1, Ordering::Release); if let Some(tx) = ready.take() { let _ = tx.send(Err(format!("cannot start a worker runtime: {e}"))); } }) else { return; }; tokio::task::LocalSet::new().block_on(&runtime, async move { let (active, drained, local_stop) = (Rc::new(Cell::new(0usize)), Rc::new(Notify::new()), LocalStop::new()); let (stop_done, idle_reaper) = (spawn_stop_mirror(stopped, local_stop.clone()), spawn_idle_reaper(local_stop.clone(), Arc::clone(&exchange))); let handoff = { let (active, drained, local_stop, listeners_open) = (Rc::clone(&active), Rc::clone(&drained), local_stop.clone(), Arc::clone(&listeners_open)); tokio::task::spawn_local(async move { let spawn_one = |acc: Accepted| { let Ok(stream) = TcpStream::from_std(acc.stream) else { return; }; active.set(active.get() + 1); let (guard, cd, ex, stop) = (ConnGuard { active: Rc::clone(&active), drained: Rc::clone(&drained) }, acc.count_guard, Arc::clone(&exchange), local_stop.clone()); tokio::task::spawn_local(async move { let _cd = cd; conn(stream, acc.peer, acc.accepted_at, acc.door, (acc.slot, guard), ex, stop).await; }); }; while let Some(first) = rx.recv().await { spawn_one(first); for _ in 0..7 { match rx.try_recv() { Ok(next) => spawn_one(next), Err(_) => break } } } listeners_open.fetch_sub(1, Ordering::Release); }) }; if let Some(tx) = ready.take() { let _ = tx.send(Ok(())); } let _ = stop_done.await; let _ = handoff.await; idle_reaper.abort(); let _ = idle_reaper.await; drained_or_cut(&active, &drained).await; }); }
    /// Waits for the open connections to end: at most 20 s, and not past one more stop signal.
    async fn drained_or_cut(active: &Cell<usize>, drained: &Notify) { let mut cut = DRAIN_CUT.subscribe(); let ended = async { while active.get() > 0 { drained.notified().await; } }; tokio::select! { () = ended => {} _ = cut.wait_for(|cut| *cut) => {} () = tokio::time::sleep(Duration::from_secs(20)) => {} } }
}

/// One worker: its runtime, its sockets, until the stop, draining open connections cleanly.
fn worker<E: Exchange>(
    share: Share,
    exchange: Arc<E>,
    mut accept_stopped: watch::Receiver<bool>,
    stopped: watch::Receiver<bool>,
    listeners_open: Arc<AtomicUsize>,
    ready: std::sync::mpsc::Sender<Result<(), String>>,
) {
    let mut ready = Some(ready);
    let fail = |ready: &mut Option<std::sync::mpsc::Sender<Result<(), String>>>, why: String| {
        listeners_open.fetch_sub(1, Ordering::Release);
        if let Some(tx) = ready.take() {
            let _ = tx.send(Err(why));
        }
    };
    let Ok(runtime) = crate::rt::current_thread()
        .map_err(|e| fail(&mut ready, format!("cannot start a worker runtime: {e}")))
    else {
        return;
    };
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async {
        let (active, drained, local_stop) = (
            Rc::new(Cell::new(0usize)),
            Rc::new(Notify::new()),
            LocalStop::new(),
        );
        let mut accept_handles: Vec<tokio::task::JoinHandle<()>> = Vec::with_capacity(share.len());
        for (socket, door) in share {
            let Ok(listener) = TcpListener::from_std(socket)
                .map_err(|e| fail(&mut ready, format!("cannot register listener socket: {e}")))
            else {
                for handle in accept_handles {
                    handle.abort();
                    let _ = handle.await;
                }
                return;
            };
            let task = accept(
                listener,
                door,
                Arc::clone(&exchange),
                accept_stopped.clone(),
                local_stop.clone(),
                Rc::clone(&active),
                Rc::clone(&drained),
            );
            accept_handles.push(tokio::task::spawn_local(task));
        }
        let stop_done = spawn_stop_mirror(stopped, local_stop.clone());
        let idle_reaper = spawn_idle_reaper(local_stop.clone(), Arc::clone(&exchange));
        let listeners_open_bg = Arc::clone(&listeners_open);
        let accept_reaper = tokio::task::spawn_local(async move {
            let _ = accept_stopped.wait_for(|stop| *stop).await;
            for handle in accept_handles {
                handle.abort();
                let _ = handle.await;
            }
            listeners_open_bg.fetch_sub(1, Ordering::Release);
        });
        if let Some(tx) = ready.take() {
            let _ = tx.send(Ok(()));
        }
        let _ = stop_done.await;
        let _ = accept_reaper.await;
        idle_reaper.abort();
        let _ = idle_reaper.await;
        drained_or_cut(&active, &drained).await;
    });
}

/// The connections every listener of the process closed past its cap.
static LISTENER_REFUSED: AtomicU64 = AtomicU64::new(0);

impl_one! {
    /// How many connections the listeners closed unanswered past their caps (`busbar_listener_cap_refusals_total`).
    pub fn listener_cap_refusals() -> u64 { LISTENER_REFUSED.load(Ordering::Acquire) }
}

/// How often one listener says that it cannot accept.
const ACCEPT_TOLD_EVERY: Duration = Duration::from_secs(10);

// Says that `listener` cannot accept (out of descriptors, mostly): its clients hang until it can.
impl_one! { fn accept_failed(listener: &TcpListener, e: &std::io::Error, told: &mut Option<Instant>) { if told.is_some_and(|at| at.elapsed() < ACCEPT_TOLD_EVERY) { return; } *told = Some(Instant::now()); let at = listener.local_addr().map(|a| a.to_string()); let at = at.unwrap_or_default(); crate::console(2, format_args!(" WARN busbar: listen: cannot accept connections, retrying listen={at} error={e}")); } }

async fn accept<E: Exchange>(
    listener: TcpListener,
    door: Door,
    exchange: Arc<E>,
    mut accept_stopped: watch::Receiver<bool>,
    stopped: LocalStop,
    active: Rc<Cell<usize>>,
    drained: Rc<Notify>,
) {
    let (mut backoff, mut told) = (Duration::ZERO, None);
    loop {
        let accepted = tokio::select! {
            biased;
            _ = accept_stopped.wait_for(|s| *s) => return,
            res = listener.accept() => res,
        };
        match accepted {
            Ok((stream, peer)) => {
                let Some(slot) = Slot::take(&door.gate) else {
                    LISTENER_REFUSED.fetch_add(1, Ordering::AcqRel);
                    drop(stream);
                    backoff = (backoff * 2).clamp(BACKOFF_FIRST, BACKOFF_CAP);
                    let at = listener
                        .local_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_default();
                    crate::console(2, format_args!(
                        " WARN busbar: listen: a connection past the listener's cap was closed unanswered; accepting again after the backoff listen={at} peer={peer} max_conns={} backoff_ms={}",
                        door.gate.max,
                        backoff.as_millis()
                    ));
                    tokio::time::sleep(backoff).await;
                    continue;
                };
                backoff = Duration::ZERO;
                active.set(active.get() + 1);
                let guard = ConnGuard {
                    active: Rc::clone(&active),
                    drained: Rc::clone(&drained),
                };
                let accepted_at = cached_now();
                tokio::task::spawn_local(conn(
                    stream,
                    peer,
                    accepted_at,
                    door.clone(),
                    (slot, guard),
                    Arc::clone(&exchange),
                    stopped.clone(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => {}
            Err(e) => {
                accept_failed(&listener, &e, &mut told);
                backoff = (backoff * 2).clamp(BACKOFF_FIRST, BACKOFF_CAP);
                tokio::time::sleep(backoff).await;
            }
        }
    }
}

/// What one accept loop serves: the transport its sessions begin on, its upgrades, TLS, and connection gate.
#[derive(Clone)]
struct Door {
    transport: Arc<Transport>,
    upgrades: Upgrades,
    tls: Option<Tls>,
    gate: Arc<Gate>,
    security: PreparedSecurity,
    limits: ConnLimits,
}

const BACKOFF_FIRST: Duration = Duration::from_millis(5);
const BACKOFF_CAP: Duration = Duration::from_millis(250);

/// The connections one listener holds at once: the descriptors this process may open, less those it holds, halved
/// (each connection may hold one upstream socket while proxied); no cap where the limit cannot be read.
#[derive(Debug)]
struct Gate {
    live: AtomicUsize,
    max: usize,
}

impl Default for Gate {
    fn default() -> Self {
        let read = || -> Option<usize> {
            let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
            let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
            let soft: usize = line.split_whitespace().nth(3)?.parse().ok()?;
            let open = std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count);
            Some((soft.saturating_sub(open) / 2).max(1))
        };
        Self {
            live: AtomicUsize::new(0),
            max: read().unwrap_or(usize::MAX),
        }
    }
}

/// One held connection: the gate's count, released when it ends.
struct Slot(Arc<Gate>);

impl Slot {
    impl_one! { fn take(gate: &Arc<Gate>) -> Option<Self> { gate.live.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| { (n < gate.max).then_some(n + 1) }).ok().map(|_| Self(Arc::clone(gate))) } }
}

impl Drop for Slot {
    impl_one! { fn drop(&mut self) { self.0.live.fetch_sub(1, Ordering::AcqRel); } }
}

struct OpenReq {
    req: WipedRequest,
    started: Instant,
    last_body: Instant,
    received: usize,
}

// Only the connection owns a fallback slot. BodyCharge clones account for bytes alone.
#[derive(Default)]
struct InboxAccounting {
    held: Rc<Cell<usize>>,
    peer_counter: Option<PeerCounter>,
}

impl Drop for InboxAccounting {
    fn drop(&mut self) {
        self.held.set(0);
        if let Some(PeerCounter::Bucket(b)) = &self.peer_counter {
            b.conns.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// The requests of one connection: those being read, and those read to their end, in order.
/// Keeps one spare `Request` to recycle `head` and `body` allocations across keep-alive requests.
#[derive(Default)]
struct Inbox {
    open: Vec<OpenReq>,
    open_body_bytes: usize,
    done: VecDeque<WipedRequest>,
    resets: Vec<u64>,
    credits: Vec<(u64, u64)>,
    peer: Option<std::net::IpAddr>,
    peer_cert: Option<Arc<[u8]>>,
    spare: Option<WipedRequest>,
    accounting: InboxAccounting,
    max_body: usize,
    budget: Option<&'static BodyBudget>,
    budget_reserve: usize,
    saw_head: bool,
    body_floor_grace: Option<Duration>,
    body_min_bps: Option<usize>,
    body_timed_out: bool,
    /// The streams whose bodies came too late, dropped from `open`: each is owed its refusal.
    expired: Vec<u64>,
}

impl_one! {
    fn write_slab_head(dst: &mut Vec<u8>, slab: busbar_plugin_sdk::slab::ValidatedSlab<'_>) { clear_wiped(dst); let bound = busbar_plugin_sdk::slab::slab_head_encoded_bound(slab); if dst.capacity() < bound { *dst = vec![0u8; bound.max(256)]; } else { dst.resize(bound, 0); } let mut w = busbar_plugin_sdk::records::Fixed::new(dst.as_mut_slice()); if busbar_plugin_sdk::slab::encode_slab_head_fixed(slab, &mut w).is_ok() { let len = w.len(); dst.truncate(len); } else { clear_wiped(dst); } }
    fn slab_head_to_secure(slab: busbar_plugin_sdk::slab::ValidatedSlab<'_>) -> SecureVec { let mut v = SecureVec::zeroed(busbar_plugin_sdk::slab::slab_head_encoded_bound(slab)); let mut w = busbar_plugin_sdk::records::Fixed::new(&mut v); if busbar_plugin_sdk::slab::encode_slab_head_fixed(slab, &mut w).is_ok() { let len = w.len(); v.truncate(len); } else { v.clear(); } v }
}

impl Inbox {
    fn body_floor_params(&self) -> (usize, usize, Duration, Duration) {
        let cap = if self.max_body > 0 {
            self.max_body
        } else {
            BODY_MAX
        };
        let bps = self.body_min_bps.unwrap_or(BODY_FLOOR_BPS);
        let grace = self.body_floor_grace.unwrap_or(BODY_FLOOR_GRACE);
        let max_dur = Duration::from_secs(((cap / bps.max(1)).max(1) as u64).max(grace.as_secs()));
        (cap, bps, grace, max_dur)
    }

    fn body_floor_ok(&self, open: &OpenReq, now: Instant) -> bool {
        let (_, bps, grace, max_dur) = self.body_floor_params();
        if bps == 0 {
            return true;
        }
        let elapsed = now.saturating_duration_since(open.started);
        elapsed < grace
            || (elapsed <= max_dur
                && (open.received as u128)
                    >= elapsed.as_nanos().saturating_mul(bps as u128) / 1_000_000_000)
    }

    impl_one! {
        fn clear_head_due(&mut self, head_due: &mut Option<tokio::time::Instant>) { if std::mem::take(&mut self.saw_head) { *head_due = None; } }
        fn release_held(&self, len: usize) { self.accounting.held.set(self.accounting.held.get().saturating_sub(len)); }
        fn take(&mut self, event: Event<'_>) { let mut now = None; self.take_inner(event, &mut now); }
        #[cfg(test)]
        fn take_at(&mut self, event: Event<'_>, now: Instant) { let mut t = Some(now); self.take_inner(event, &mut t); }
        fn recycle(&mut self, request: impl Into<WipedRequest>) { note_worker_activity(); let mut r = request.into(); r.0.budget_charge.release(); r.clear(); if self.spare.is_none() && r.0.head.capacity() <= 8 * 1024 { (r.0.over, r.0.budget_exhausted) = (false, false); self.spare = Some(r); } }
    }

    // When `open` is late: its next piece overdue, or its bytes under the throughput floor.
    impl_one! { fn body_due(&self, open: &OpenReq, read_timeout: Duration) -> Instant { let (_, bps, grace, max_dur) = self.body_floor_params(); let due = open.last_body + read_timeout; if bps == 0 { return due; } let ns = (open.received as u128).saturating_mul(1_000_000_000) / (bps as u128); let floor = Duration::from_nanos(u64::try_from(ns).unwrap_or(u64::MAX)).max(grace).min(max_dur); due.min(open.started + floor + Duration::from_millis(1)) } }

    impl_one! { fn next_body_deadline(&self, read_timeout: Duration) -> Option<tokio::time::Instant> { let due = self.open.iter().map(|o| self.body_due(o, read_timeout)); due.min().map(tokio::time::Instant::from_std) } }

    // Drops every open request that is late.
    impl_one! { fn expire(&mut self, read_timeout: Duration) { let now = cached_now(); let late = |i: &Self| { let mut open = i.open.iter(); open.position(|o| i.body_due(o, read_timeout) <= now) }; while let Some(at) = late(self) { self.drop_late(at); } } }

    impl_one! { fn drop_late(&mut self, at: usize) { let late = self.open.swap_remove(at).req; self.open_body_bytes = self.open_body_bytes.saturating_sub(late.0.body.len()); self.expired.push(late.0.stream); self.body_timed_out = true; } }

    // Nothing was read for `by`: no body is late for it.
    impl_one! { fn pause(&mut self, by: Duration) { for open in &mut self.open { open.started += by; open.last_body += by; } } }

    fn take_inner(&mut self, event: Event<'_>, now: &mut Option<Instant>) {
        match event {
            Event::Head { stream, end, .. } | Event::SlabHead { stream, end, .. } => {
                self.saw_head = true;
                let mut req = self.spare.take().unwrap_or_default();
                req.0.budget_charge.release();
                (req.0.stream, req.0.over, req.0.budget_exhausted, req.0.peer) =
                    (stream, false, false, self.peer);
                match event {
                    Event::Head { head, .. } => {
                        clear_wiped(&mut req.0.head);
                        append_wiped(&mut req.0.head, head.rest());
                    }
                    Event::SlabHead { slab, .. } => write_slab_head(&mut req.0.head, slab),
                    _ => {}
                }
                clear_wiped(&mut req.0.body);
                req.0.tls_peer_cert.clone_from(&self.peer_cert);
                if end {
                    self.done.push_back(req);
                } else {
                    let t = *now.get_or_insert_with(cached_now);
                    self.open.push(OpenReq {
                        req,
                        started: t,
                        last_body: t,
                        received: 0,
                    });
                }
            }
            Event::Body { stream, bytes, .. } => {
                if !bytes.is_empty() {
                    let credit = bytes.len() as u64;
                    if let Some((_, existing)) = self.credits.iter_mut().find(|(s, _)| *s == stream)
                    {
                        *existing = existing.saturating_add(credit);
                    } else {
                        self.credits.push((stream, credit));
                    }
                }
                let (cap, _, _, _) = self.body_floor_params();
                if let Some(at) = self.open.iter().position(|r| r.req.0.stream == stream) {
                    let t = *now.get_or_insert_with(cached_now);
                    if !bytes.is_empty() {
                        self.open[at].last_body = t;
                    }
                    self.open[at].received = self.open[at].received.saturating_add(bytes.len());
                    if !self.body_floor_ok(&self.open[at], t) {
                        return self.drop_late(at);
                    }
                    if self.open[at].req.0.budget_exhausted {
                        return;
                    }
                    if !bytes.is_empty() && self.accounting.peer_counter.is_none() {
                        self.accounting.peer_counter = self.peer.map(peer_counter);
                    }
                    let open = &mut self.open[at];
                    let total_body = self
                        .open_body_bytes
                        .saturating_add(self.accounting.held.get());
                    let budget = self.budget.unwrap_or(&GLOBAL_BODY_BUDGET);
                    let over =
                        open.req.0.over || open.req.0.body.len().saturating_add(bytes.len()) > cap;
                    // One connection holds what one source may: past it the request is refused 503 (no room), not 413.
                    let crowded = total_body.saturating_add(bytes.len()) > cap.max(PEER_BODY_MAX);
                    if !over
                        && !crowded
                        && open.req.0.budget_charge.charge(
                            budget,
                            self.budget_reserve,
                            bytes.len(),
                            self.accounting.peer_counter.as_ref().map(|p| (p, cap)),
                        )
                    {
                        if open.req.0.body.capacity() == 0
                            && !bytes.is_empty()
                            && bytes.len() <= BODY_STASH_BUF_MAX
                        {
                            open.req.0.body = take_body_buf();
                        }
                        append_wiped(&mut open.req.0.body, bytes);
                        self.open_body_bytes = self.open_body_bytes.saturating_add(bytes.len());
                    } else {
                        self.open_body_bytes =
                            self.open_body_bytes.saturating_sub(open.req.0.body.len());
                        open.req.0.budget_charge.release();
                        return_body_buf(std::mem::take(&mut open.req.0.body));
                        if over {
                            open.req.0.over = true;
                        } else {
                            open.req.0.budget_exhausted = true;
                        }
                    }
                }
            }
            Event::End(stream) => {
                if let Some(at) = self.open.iter().position(|r| r.req.0.stream == stream) {
                    let open = self.open.swap_remove(at);
                    let len = open.req.0.body.len();
                    self.open_body_bytes = self.open_body_bytes.saturating_sub(len);
                    self.accounting
                        .held
                        .set(self.accounting.held.get().saturating_add(len));
                    self.done.push_back(open.req);
                }
            }
            Event::Reset(stream, _) => {
                self.open.retain(|r| {
                    if r.req.0.stream == stream {
                        self.open_body_bytes =
                            self.open_body_bytes.saturating_sub(r.req.0.body.len());
                        false
                    } else {
                        true
                    }
                });
                let held = &self.accounting.held;
                self.done.retain(|r| {
                    if r.0.stream == stream {
                        held.set(held.get().saturating_sub(r.0.body.len()));
                        false
                    } else {
                        true
                    }
                });
                self.resets.push(stream);
            }
            Event::Whole {
                stream,
                end,
                head,
                body,
            } => {
                self.take_inner(
                    Event::Head {
                        stream,
                        end: false,
                        head,
                    },
                    now,
                );
                if !body.is_empty() {
                    self.take_inner(
                        Event::Body {
                            stream,
                            flags: 0,
                            bytes: body,
                        },
                        now,
                    );
                }
                if end {
                    self.take_inner(Event::End(stream), now);
                }
            }
            Event::SlabWhole {
                stream,
                end,
                slab,
                body,
            } => {
                self.take_inner(
                    Event::SlabHead {
                        stream,
                        end: false,
                        slab,
                    },
                    now,
                );
                if !body.is_empty() {
                    self.take_inner(
                        Event::Body {
                            stream,
                            flags: 0,
                            bytes: body,
                        },
                        now,
                    );
                }
                if end {
                    self.take_inner(Event::End(stream), now);
                }
            }
            Event::Trailers { .. }
            | Event::Opened(_)
            | Event::Upgrade(_)
            | Event::Leftover(_)
            | Event::Full(_)
            | Event::Writable(_) => {}
        }
    }
}

impl_one! {
    fn take_ws_event(event: Event<'_>, queue: &mut VecDeque<Msg>, ws_closed: &mut bool, ws_gone: &mut bool) { match event { Event::Body { flags, bytes, .. } => queue.push_back(Msg::Message { flags, bytes: SecureVec::from(bytes) }), Event::End(_) => *ws_closed = true, Event::Reset(_, _) => *ws_gone = true, _ => {} } }
}

#[derive(Default)]
struct WsState {
    msg_queue: VecDeque<Msg>,
    msg_input: InputBuf,
    msg_chunk: WipedVec,
    ws_closed: bool,
    ws_gone: bool,
}

/// One request's answer on an accepted connection.
struct Answer<'c> {
    tcp: &'c mut ConnStream,
    write_timeout: Option<Duration>,
    batch_started: Option<Instant>,
    session: &'c mut Session,
    stream: u64,
    out: &'c mut Vec<u8>,
    close: bool,
    wake: Option<u64>,
    upgrades: &'c [(String, Arc<Transport>)],
    req_head: &'c [u8],
    peer: &'c str,
    local: &'c str,
    alpn: &'c str,
    tls: bool,
    security: &'c PreparedSecurity,
    stopped: &'c LocalStop,
    sleep: &'c mut Timer,
    upgraded: bool,
    ws: Option<Box<WsState>>,
}

/// Unconsumed transport input buffered across reads, enforcing the ABI no-spin rule
/// (two consecutive `TAKEN == 0` on non-empty input is a fault) and [`INPUT_CAP`].
#[derive(Default)]
struct InputBuf {
    buf: SecureVec,
    zero_taken: bool,
}

impl InputBuf {
    impl_one! { fn is_empty(&self) -> bool { self.buf.is_empty() } }

    fn stage(&mut self, incoming: &[u8]) -> Result<usize, &'static str> {
        if self.buf.is_empty() {
            return Ok(0);
        }
        if self.buf.len().saturating_add(incoming.len()) > INPUT_CAP {
            self.buf.clear();
            return Err("transport unconsumed input exceeded 1 MiB cap");
        }
        self.buf.extend_from_slice(incoming);
        Ok(incoming.len())
    }

    fn slice<'a>(&'a self, incoming: &'a [u8], off: usize) -> &'a [u8] {
        if self.buf.is_empty() {
            incoming.get(off..).unwrap_or_default()
        } else {
            self.buf.as_slice()
        }
    }

    fn record_taken(
        &mut self,
        taken: usize,
        incoming: &[u8],
        off: &mut usize,
    ) -> Result<bool, &'static str> {
        if taken == 0 {
            if self.zero_taken {
                self.buf.clear();
                return Err("transport returned TAKEN 0 twice in a row on non-empty input");
            }
            self.zero_taken = true;
            if self.buf.is_empty() && *off < incoming.len() {
                let tail = incoming.get(*off..).unwrap_or_default();
                if tail.len() > INPUT_CAP {
                    return Err("transport unconsumed input exceeded 1 MiB cap");
                }
                self.buf.extend_from_slice(tail);
            }
            return Ok(true);
        }
        self.zero_taken = false;
        if self.buf.is_empty() {
            *off += taken;
        } else {
            self.buf.consume(taken);
            self.buf.shrink_when_empty(0);
        }
        Ok(false)
    }
}

/// Feeds `buf` (buffered in `input` across partial frames) to `step`, which returns bytes consumed.
fn feed_chunks(
    input: &mut InputBuf,
    buf: &[u8],
    mut step: impl FnMut(&[u8]) -> Result<usize, String>,
) -> Result<(), String> {
    let mut off = input.stage(buf).map_err(str::to_owned)?;
    loop {
        let slice = input.slice(buf, off);
        if slice.is_empty() {
            return Ok(());
        }
        let taken = step(slice)?.min(slice.len());
        if input.record_taken(taken, buf, &mut off)? {
            return Ok(());
        }
    }
}

impl Answer<'_> {
    impl_one! {
        fn ws_mut(&mut self) -> &mut WsState { self.ws.get_or_insert_with(|| Box::new(WsState::default())) }
        fn next_msg(&mut self) -> Option<Msg> { let ws = self.ws.as_mut()?; ws.msg_queue.pop_front().or_else(|| ws.ws_closed.then_some(Msg::Closed)).or_else(|| ws.ws_gone.then_some(Msg::Gone)) }
    }

    fn ingest_ws_chunk(&mut self, n: usize) {
        let Some(ws) = self.ws.as_deref_mut() else {
            return;
        };
        note_worker_activity();
        let buf = ws.msg_chunk.get(..n).unwrap_or_default();
        let (session, out, wake) = (&mut *self.session, &mut *self.out, &mut self.wake);
        if feed_chunks(&mut ws.msg_input, buf, |slice| {
            let flow = session.ingest(slice, out, &mut |ev| {
                take_ws_event(ev, &mut ws.msg_queue, &mut ws.ws_closed, &mut ws.ws_gone);
            })?;
            *wake = sooner(*wake, flow.wake);
            ws.ws_gone |= flow.close;
            Ok::<usize, String>(flow.taken)
        })
        .is_err()
        {
            ws.ws_gone = true;
        }
    }
}

impl_one! {
    thread_local! { static WRITE_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }
    struct ScratchWipe<'a>(std::cell::RefMut<'a, Vec<u8>>, usize);
    impl Drop for ScratchWipe<'_> { fn drop(&mut self) { let end = self.1.min(self.0.len()); wipe_bytes(&mut self.0[..end]); } }
    struct WipeStack<const N: usize>([u8; N], usize);
    impl<const N: usize> Drop for WipeStack<N> { fn drop(&mut self) { wipe_bytes(&mut self.0[..self.1]); } }
    fn try_write_vectored_plain(tcp: &TcpStream, iov: &[std::io::IoSlice<'_>], mut public: u8) -> Result<usize, String> { let res = if iov.len() == 1 { tcp.try_write(iov[0].as_ref()) } else { let total: usize = iov.iter().map(|s| s.len()).sum(); if total <= 4096 { WRITE_SCRATCH.with(|cell| { if let Ok(mut buf) = cell.try_borrow_mut() { if buf.len() < 4096 { buf.resize(4096, 0); } let mut scratch = ScratchWipe(buf, total); let mut at = 0; for slice in iov { let b = slice.as_ref(); if public & 1 != 0 { scratch.0[at..at + b.len()].copy_from_slice(b); } else { busbar_plugin_sdk::secure::copy_bytes(&mut scratch.0[at..at + b.len()], b); } at += b.len(); public >>= 1; } tcp.try_write(&scratch.0[..total]) } else { tcp.try_write_vectored(iov) } }) } else { tcp.try_write_vectored(iov) } }; match res { Ok(0) => Err("write: zero bytes".into()), Ok(n) => Ok(n), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(0), Err(e) => Err(format!("write: {e}")) } }
    fn call_stamped<T>(parts: &[&[u8]], stamped: &[u8], f: impl FnOnce(&[&[u8]]) -> T) -> T { if parts.len() <= 4 { let mut adj: [&[u8]; 4] = [&[]; 4]; adj[0] = stamped; adj[1..parts.len()].copy_from_slice(&parts[1..]); f(&adj[..parts.len()]) } else { let mut adj = Vec::with_capacity(parts.len()); adj.push(stamped); adj.extend_from_slice(&parts[1..]); f(&adj) } }
    /// Stamps security response headers onto `parts[0]` when `pieces` includes `E_HEAD`, calling `f` with the slice.
    fn with_stamped_head<T>(security: &PreparedSecurity, tls: bool, pieces: u32, parts: &[&[u8]], f: impl FnOnce(&[&[u8]]) -> T) -> T {
        let Some(&head) = (pieces & t::E_HEAD != 0).then(|| parts.first()).flatten() else { return f(parts); };
        let (add_hsts, add_nosniff) = stamp_flags(head, tls && security.hsts_rec.is_some(), security.nosniff);
        if !add_hsts && !add_nosniff { return f(parts); }
        let (hsts, nosniff) = (if add_hsts { security.hsts_rec.as_deref().unwrap_or_default() } else { &[] }, if add_nosniff { &NOSNIFF_REC[..] } else { &[] });
        let (mid, total) = (head.len() + hsts.len(), head.len() + hsts.len() + nosniff.len());
        if total <= 1024 {
            let mut stack = WipeStack([0u8; 1024], total);
            busbar_plugin_sdk::secure::copy_bytes(&mut stack.0[..head.len()], head); busbar_plugin_sdk::secure::copy_bytes(&mut stack.0[head.len()..mid], hsts); busbar_plugin_sdk::secure::copy_bytes(&mut stack.0[mid..total], nosniff);
            call_stamped(parts, &stack.0[..total], f)
        } else {
            let mut buf = WipedVec(vec![0u8; total]);
            busbar_plugin_sdk::secure::copy_bytes(&mut buf[..head.len()], head); busbar_plugin_sdk::secure::copy_bytes(&mut buf[head.len()..mid], hsts); busbar_plugin_sdk::secure::copy_bytes(&mut buf[mid..total], nosniff);
            call_stamped(parts, &buf, f)
        }
    }
}

impl Respond for Answer<'_> {
    impl_one! {
        fn security_policy(&self) -> (Option<&str>, bool) { (if self.tls { self.security.hsts_val.as_deref() } else { None }, self.security.nosniff) }
        fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> { self.emit_stamped(pieces, arg, parts, false) }
    }

    fn emit_stamped(
        &mut self,
        pieces: u32,
        arg: u32,
        parts: &[&[u8]],
        head_stamped: bool,
    ) -> Result<(), String> {
        let (mut up_proto, mut leftover) = (None::<String>, WipedVec::default());
        let plain_direct = matches!(self.tcp, ConnStream::Plain(_))
            && !self.tls
            && !self.upgraded
            && self.out.is_empty()
            && self.write_timeout.is_some();
        let mut run_emit = |effective: &[&[u8]]| {
            let mut on_ev = |ev: Event<'_>| match ev {
                Event::Upgrade(proto) => up_proto = Some(proto.to_owned()),
                Event::Leftover(bytes) => append_wiped(&mut leftover, bytes),
                _ => {}
            };
            if plain_direct {
                if let ConnStream::Plain(tcp) = &*self.tcp {
                    let res = self.session.emit_direct(
                        self.stream,
                        pieces,
                        arg,
                        effective,
                        self.out,
                        |iov, public| try_write_vectored_plain(tcp, iov, public),
                        &mut on_ev,
                    );
                    if res.is_err() {
                        self.write_timeout = None;
                    }
                    return res;
                }
            }
            self.session
                .emit(self.stream, pieces, arg, effective, self.out, &mut on_ev)
        };
        let flow = if head_stamped {
            run_emit(parts)?
        } else {
            with_stamped_head(self.security, self.tls, pieces, parts, run_emit)?
        };
        self.close |= flow.close;
        self.wake = sooner(self.wake, flow.wake);
        if let Some(proto) = up_proto {
            let Some((_, tr)) = self
                .upgrades
                .iter()
                .find(|(w, _)| w.eq_ignore_ascii_case(&proto))
            else {
                return Err(format!("no transport serves upgrade protocol `{proto}`"));
            };
            let resp_head = if pieces & t::E_HEAD != 0 {
                parts.first().copied().unwrap_or_default()
            } else {
                &[]
            };
            let mut adopted_head =
                WipedVec(Vec::with_capacity(self.req_head.len() + resp_head.len()));
            append_wiped(&mut adopted_head, self.req_head);
            append_wiped(&mut adopted_head, resp_head);
            let conn = Conn {
                role: ROLE_SERVER,
                flags: t::CONN_UPGRADED | if self.tls { t::CONN_TLS } else { 0 },
                peer: self.peer,
                local: self.local,
                alpn: self.alpn,
                head: &adopted_head,
                leftover: &leftover,
                ..Conn::default()
            };
            let (mut q, mut closed, mut gone) = (VecDeque::new(), false, false);
            let (ws_session, ws_flow) = Session::begin(tr, &conn, self.out, &mut |ev| {
                take_ws_event(ev, &mut q, &mut closed, &mut gone);
            })?;
            *self.session = ws_session;
            self.stream = 1;
            self.upgraded = true;
            self.close = true;
            self.wake = sooner(self.wake, ws_flow.wake);
            let ws = self.ws_mut();
            ws.msg_queue.extend(q);
            ws.ws_closed |= closed;
            ws.ws_gone |= gone;
        }
        Ok(())
    }

    impl_one! {
        async fn flush(&mut self) -> Result<(), String> {
            let Some(due) = self.write_timeout else { return Err("client write failed".into()); };
            if self.out.is_empty() && self.batch_started.is_none() { if self.upgraded && self.out.capacity() > READ_LARGE { *self.out = Vec::with_capacity(2048); } return Ok(()); }
            if self.upgraded { note_worker_activity(); }
            if self.batch_started.is_none() && !due.is_zero() { if let Some(sent) = try_write_now(self.tcp, self.out) { if sent.is_err() { self.write_timeout = None; } return sent; } }
            // A concurrent read may cancel a flush. Resuming it must not restart the clock.
            let now = cached_now();
            let left = due.saturating_sub(now.saturating_duration_since(*self.batch_started.get_or_insert(now)));
            let sent = if left.is_zero() { Err("client write timed out".into()) } else { within(left, write_pending(self.tcp, self.out)).await.unwrap_or_else(|| Err("client write timed out".into())) };
            self.batch_started = None; if sent.is_err() { self.write_timeout = None; } sent
        }
        fn has_pending(&self) -> bool { !self.out.is_empty() }
        fn is_gone(&self) -> bool { self.write_timeout.is_none() || self.tcp.read_closed() }
        fn cut(&mut self) { self.close = true; }
        fn upgrade(&mut self) -> bool { self.upgraded }
    }

    impl_one! {
        async fn cancelled(&mut self) { let close = self.close; match &mut *self.tcp { ConnStream::Plain(tcp) => { let mut buf = [0u8; 1]; match tcp.peek(&mut buf).await { Err(_) => {} Ok(0) if !close => {} Ok(_) => std::future::pending().await, } }   ConnStream::Tls(tls) => match tokio::io::AsyncBufReadExt::fill_buf(&mut tls.0).await { Err(_) => {} Ok(buf) if buf.is_empty() && !close => {} Ok(_) => std::future::pending().await, }, #[cfg(test)] ConnStream::Duplex(_) => std::future::pending().await, } }
    }

    async fn message(&mut self) -> Msg {
        if !self.upgraded {
            return Msg::Gone;
        }
        if let Some(m) = self.next_msg() {
            return m;
        }
        if self.flush().await.is_err() {
            self.ws_mut().ws_gone = true;
            return Msg::Gone;
        }
        if self.ws_mut().msg_chunk.is_empty() {
            self.ws_mut().msg_chunk = WipedVec(vec![0u8; READ]);
        }
        loop {
            if self.stopped.is_stopped() {
                return Msg::Draining;
            }
            let read = {
                let ws = self.ws.get_or_insert_with(Default::default);
                tokio::select! {
                    biased;
                    () = self.stopped.wait() => return Msg::Draining,
                    res = read_or_wake(&mut *self.tcp, &mut ws.msg_chunk, self.wake, None, self.sleep) => res,
                }
            };
            let ReadStep::Read(read) = read else {
                self.wake = None;
                let ws = self.ws.as_deref_mut().expect("ws initialized");
                let (q, cl, gn) = (&mut ws.msg_queue, &mut ws.ws_closed, &mut ws.ws_gone);
                let flow = self
                    .session
                    .timer(self.out, &mut |ev| take_ws_event(ev, q, cl, gn));
                // Recorded before the flush: a caller may drop this future while it waits.
                match flow {
                    Ok(f) => {
                        self.wake = f.wake;
                        self.ws_mut().ws_gone |= f.close;
                    }
                    Err(_) => self.ws_mut().ws_gone = true,
                }
                if self.flush().await.is_err() {
                    return Msg::Gone;
                }
                if let Some(m) = self.next_msg() {
                    return m;
                }
                continue;
            };
            let Ok(n) = read else {
                self.ws_mut().ws_gone = true;
                return Msg::Gone;
            };
            if n == 0 {
                let ws = self.ws.as_deref_mut().expect("ws initialized");
                let (q, cl, gn) = (&mut ws.msg_queue, &mut ws.ws_closed, &mut ws.ws_gone);
                let _ = self
                    .session
                    .ingest(&[], self.out, &mut |ev| take_ws_event(ev, q, cl, gn));
                let _ = self.flush().await;
                return self.next_msg().unwrap_or(Msg::Gone);
            }
            self.ingest_ws_chunk(n);
            if self.flush().await.is_err() {
                self.ws_mut().ws_gone = true;
                return Msg::Gone;
            }
            if let Some(m) = self.next_msg() {
                return m;
            }
        }
    }

    fn close(&mut self, reason: u32) {
        if self.upgraded {
            let _ = self
                .session
                .emit(0, t::E_CLOSE, reason, &[], self.out, &mut |_| {});
        }
        self.close = true;
    }
}

impl_one! {
    fn advance_track(track: Option<(&mut Option<usize>, &mut bool)>, n: usize) { if n == 0 { return; }; if let Some((at, w)) = track { if let Some(k) = *at { if n > k { *w = true; *at = None; } else { *at = Some(k - n); } } } }
    /// Non-blocking write+flush fast path before arming a timeout or reading the clock.
    fn try_write_now<S: AsyncWrite + Unpin + ?Sized>(tcp: &mut S, out: &mut Vec<u8>) -> Option<Result<(), String>> { try_write_now_to(tcp, out, None) }
    fn try_write_now_to<S: AsyncWrite + Unpin + ?Sized>(tcp: &mut S, out: &mut Vec<u8>, track: Option<(&mut Option<usize>, &mut bool)>) -> Option<Result<(), String>> {
        let (mut cx, mut off) = (Context::from_waker(std::task::Waker::noop()), 0usize);
        let res = loop {
            if off < out.len() { match Pin::new(&mut *tcp).poll_write(&mut cx, &out[off..]) { Poll::Ready(Ok(0)) => break Some(Err("write: zero bytes".into())), Poll::Ready(Ok(n)) => off += n, Poll::Ready(Err(e)) => break Some(Err(format!("write: {e}"))), Poll::Pending => break None } }
            else if off > 0 { match Pin::new(&mut *tcp).poll_flush(&mut cx) { Poll::Ready(Ok(())) => break Some(Ok(())), Poll::Ready(Err(e)) => break Some(Err(format!("flush: {e}"))), Poll::Pending => break None } }
            else { break Some(Ok(())); }
        };
        advance_track(track, off);
        shift_wiped(out, off);
        res
    }
    async fn write_pending<S: AsyncWrite + Unpin + ?Sized>(tcp: &mut S, out: &mut Vec<u8>) -> Result<(), String> { write_pending_to(tcp, out, None).await }
    async fn write_pending_to<S: AsyncWrite + Unpin + ?Sized>(tcp: &mut S, out: &mut Vec<u8>, track: Option<(&mut Option<usize>, &mut bool)>) -> Result<(), String> { if out.is_empty() { tcp.flush().await.map_err(|e| format!("flush: {e}")) } else { write_to(tcp, out, track).await } }
    /// The timer surrounds the entire drain, including TLS flush. A failed batch is never retried.
    async fn write_batch<S: AsyncWrite + Unpin + ?Sized>(tcp: &mut S, out: &mut Vec<u8>, due: Duration) -> Result<(), String> { if due.is_zero() { return Err("client write timed out".into()); }; if let Some(res) = try_write_now(tcp, out) { return res; } within(due, write_pending(tcp, out)).await.unwrap_or_else(|| Err("client write timed out".into())) }
    async fn write<S: AsyncWrite + Unpin + ?Sized>(tcp: &mut S, out: &mut Vec<u8>) -> Result<(), String> { write_to(tcp, out, None).await }
    async fn write_to<S: AsyncWrite + Unpin + ?Sized>(tcp: &mut S, out: &mut Vec<u8>, track: Option<(&mut Option<usize>, &mut bool)>) -> Result<(), String> { struct Cursor<'a>(&'a mut Vec<u8>, usize, Option<(&'a mut Option<usize>, &'a mut bool)>); impl Drop for Cursor<'_> { fn drop(&mut self) { advance_track(self.2.take(), self.1); shift_wiped(self.0, self.1); } } let mut c = Cursor(out, 0, track); while c.1 < c.0.len() { let n = tcp.write(&c.0[c.1..]).await.map_err(|e| format!("write: {e}"))?; if n == 0 { return Err("write: zero bytes".into()); } c.1 += n; } if c.1 > 0 { tcp.flush().await.map_err(|e| format!("flush: {e}"))?; } Ok(()) }
}

impl_one! { fn cleartext_alpn(proto: &str) -> &'static str { match proto { "h2c" => "h2", _ => "", } } }

/// A failed server handshake's close: follows tokio-rustls's alert with a FIN and discards the
/// peer's remaining bytes until EOF (bounded by the listener's handshake timeout), avoiding a
/// TCP RST that races ahead of the fatal alert.
async fn linger(mut carrier: TcpStream) {
    if carrier.shutdown().await.is_ok() {
        let _ = tokio::io::copy(&mut carrier, &mut tokio::io::sink()).await;
    }
}

/// The longest an ordinary close waits for the peer's own, and the longest it waits for the peer's next byte.
const LINGER: Duration = Duration::from_secs(30);
const LINGER_IDLE: Duration = Duration::from_secs(5);

/// Ends a connection from this side: a FIN, then what the peer still sends is read and dropped until it closes too.
/// A socket closed over unread input answers with a RST that can destroy the answer just written.
async fn hang_up<S: AsyncRead + AsyncWrite + Unpin>(tcp: &mut S, due: Duration) {
    let gone = async {
        if tcp.shutdown().await.is_err() {
            return;
        }
        let mut dropped = WipedVec(vec![0u8; 1024]);
        while matches!(
            within(LINGER_IDLE, tcp.read(&mut dropped)).await,
            Some(Ok(1..))
        ) {}
    };
    let _ = within(due.min(LINGER), gone).await;
}

/// Server TLS stream wrapper that flushes control records rustls queues during reads
/// (`no_renegotiation` warnings, `KeyUpdate` answers, and fatal alerts).
struct TlsConn(tokio_rustls::server::TlsStream<TcpStream>);

impl AsyncRead for TlsConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let read = Pin::new(&mut self.0).poll_read(cx, buf);
        busbar_crypto::tls::write_progress::queue_key_update_answer(&mut **self.0.get_mut().1);
        if !self.0.get_ref().1.wants_write() {
            return read;
        }
        match (read, Pin::new(&mut self.0).poll_flush(cx)) {
            (Poll::Pending, Poll::Ready(Err(err))) => Poll::Ready(Err(err)),
            (read, _) => read,
        }
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    impl_one! {
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { Pin::new(&mut self.0).poll_flush(cx) }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { Pin::new(&mut self.0).poll_shutdown(cx) }
    }
}

/// Accepted server byte stream: plain TCP inline (zero heap alloc) or boxed TLS.
enum ConnStream {
    Plain(TcpStream),
    Tls(Box<TlsConn>),
    #[cfg(test)]
    Duplex(tokio::io::DuplexStream),
}

impl AsyncRead for ConnStream {
    impl_one! { fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> { match self.get_mut() { Self::Plain(s) => Pin::new(s).poll_read(cx, buf), Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf), #[cfg(test)] Self::Duplex(s) => Pin::new(s).poll_read(cx, buf) } } }
}

impl AsyncWrite for ConnStream {
    impl_one! {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> { match self.get_mut() { Self::Plain(s) => Pin::new(s).poll_write(cx, buf), Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf), #[cfg(test)] Self::Duplex(s) => Pin::new(s).poll_write(cx, buf) } }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { match self.get_mut() { Self::Plain(s) => Pin::new(s).poll_flush(cx), Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx), #[cfg(test)] Self::Duplex(s) => Pin::new(s).poll_flush(cx) } }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { match self.get_mut() { Self::Plain(s) => Pin::new(s).poll_shutdown(cx), Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx), #[cfg(test)] Self::Duplex(s) => Pin::new(s).poll_shutdown(cx) } }
    }
}

impl ConnStream {
    /// Whether the peer closed its sending side, learned from the socket's readiness without taking a byte.
    fn read_closed(&self) -> bool {
        let tcp = match self {
            Self::Plain(tcp) => tcp,
            Self::Tls(tls) => tls.0.get_ref().0,
            #[cfg(test)]
            Self::Duplex(_) => return false,
        };
        let ready = std::pin::pin!(tcp.ready(tokio::io::Interest::READABLE));
        let polled = ready.poll(&mut Context::from_waker(std::task::Waker::noop()));
        matches!(polled, Poll::Ready(Ok(state)) if state.is_read_closed())
    }
}

/// One accepted connection: secured first when its listener terminates TLS (a handshake that fails, or does not
/// finish within the bound, ends the connection before any byte reaches the transport), then served.
async fn conn<E: Exchange>(
    tcp: TcpStream,
    peer: SocketAddr,
    accepted_at: Instant,
    door: Door,
    (_slot, _guard): (Slot, ConnGuard),
    exchange: Arc<E>,
    stopped: LocalStop,
) {
    let _ = tcp.set_nodelay(true);
    let local = tcp.local_addr().map(|a| a.to_string()).unwrap_or_default();
    let meta = |peer_cert, alpn, is_tls, head_start| ServeConnMeta {
        peer,
        peer_cert,
        local: &local,
        alpn,
        is_tls,
        security: &door.security,
        limits: &door.limits,
        head_start,
    };
    let Some(tls) = door.tls else {
        return serve_conn(
            ConnStream::Plain(tcp),
            meta(None, "", false, accepted_at),
            (door.transport, door.upgrades),
            exchange,
            stopped,
        )
        .await;
    };
    let accepted = tokio::time::timeout(tls.handshake, async {
        match tls.acceptor.accept(tcp).into_fallible().await {
            Ok(stream) => Ok(stream),
            Err((err, carrier)) => {
                linger(carrier).await;
                Err(err)
            }
        }
    })
    .await;
    if let Ok(Ok(secured)) = accepted {
        let handshake_done = Instant::now();
        let alpn = alpn_str(secured.get_ref().1.alpn_protocol(), "");
        let peer_cert = secured
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| Arc::<[u8]>::from(c.as_ref()));
        serve_conn(
            ConnStream::Tls(Box::new(TlsConn(secured))),
            meta(peer_cert, &alpn, true, handshake_done),
            (door.transport, door.upgrades),
            exchange,
            stopped,
        )
        .await;
    }
}

/// Per-connection metadata passed from `conn` into `serve_conn`.
struct ServeConnMeta<'a> {
    peer: SocketAddr,
    peer_cert: Option<Arc<[u8]>>,
    local: &'a str,
    alpn: &'a str,
    is_tls: bool,
    security: &'a PreparedSecurity,
    limits: &'a ConnLimits,
    head_start: Instant,
}

impl_one! {
    fn try_ready_read(tcp: &ConnStream, chunk: &mut [u8], streak: &mut u8, allow: bool) -> Option<ReadStep> { if !allow || *streak >= 4 { *streak = 0; return None; } match tcp { ConnStream::Plain(s) => match s.try_read(chunk) { Ok(n) => { *streak += 1; Some(ReadStep::Read(Ok(n))) } Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => { *streak = 0; None } Err(e) => Some(ReadStep::Read(Err(e))) }, _ => None } }
}

/// One connection's bytes: its session begins, then every read is ingested and every request it frames answered.
async fn serve_conn<E: Exchange>(
    mut tcp: ConnStream,
    meta_in: ServeConnMeta<'_>,
    (transport, upgrades): (Arc<Transport>, Upgrades),
    exchange: Arc<E>,
    stopped: LocalStop,
) {
    let ServeConnMeta {
        peer,
        peer_cert,
        local,
        alpn,
        is_tls,
        security,
        limits,
        head_start,
    } = meta_in;
    let read_timeout = limits.read_timeout;
    let mut head_due = Some(tokio::time::Instant::from_std(head_start) + read_timeout);
    let (mut out, mut inbox) = (
        WipedVec::default(),
        Inbox {
            peer: Some(peer.ip()),
            peer_cert,
            max_body: limits.max_body,
            budget: Some(limits.body_budget),
            budget_reserve: limits.budget_reserve,
            body_floor_grace: Some(BODY_FLOOR_GRACE.min(read_timeout)),
            ..Inbox::default()
        },
    );
    let peer_text = peer.to_string();
    let conn = Conn {
        role: ROLE_SERVER,
        flags: if is_tls { t::CONN_TLS } else { 0 },
        peer: &peer_text,
        local,
        alpn,
        ..Conn::default()
    };
    let (mut session, flow) =
        match Session::begin(&transport, &conn, &mut out, &mut |e| inbox.take(e)) {
            Ok(begun) => begun,
            Err(e) => return warn("session", &e),
        };
    inbox.clear_head_due(&mut head_due);
    if flow.multiplex {
        return Box::pin(serve_conn_h2(
            tcp,
            (session, out, inbox, flow, None),
            (is_tls, security.clone(), limits, head_due),
            exchange,
            stopped,
        ))
        .await;
    }
    let mut sleep = new_timer();
    let meta = (
        &*upgrades,
        &*peer_text,
        local,
        alpn,
        is_tls,
        security,
        limits.write_timeout,
    );
    macro_rules! run_settle {
        ($flow:expr) => {{
            let Some((next, answered)) = settle(
                (&mut tcp, &mut session, &mut *out),
                (&mut inbox, &*exchange, &stopped, &mut sleep),
                meta,
                $flow,
            )
            .await
            else {
                return;
            };
            if answered && inbox.open.is_empty() && inbox.done.is_empty() {
                inbox.saw_head = false;
                if out.is_empty() && out.capacity() > 16 * 1024 {
                    out = WipedVec::default();
                }
                head_due = Some(cached_tokio_now() + read_timeout);
            }
            next
        }};
    }
    let mut wake = run_settle!(flow);
    let (mut input, mut chunk, mut first_read, mut preface, mut ready_streak) = (
        InputBuf::default(),
        WipedVec(vec![0u8; READ_INITIAL]),
        true,
        WipedVec::default(),
        0u8,
    );
    let stop_wait = stopped.wait();
    tokio::pin!(stop_wait);
    'conn: loop {
        // A drain waits for a request whose body is still arriving; its deadlines go on.
        if stopped.is_stopped() && inbox.open.is_empty() && inbox.expired.is_empty() {
            // Idle pooled clients may never answer the FIN: a stop does not wait long for them.
            return hang_up(&mut tcp, limits.write_timeout.min(Duration::from_secs(1))).await;
        }
        if let Some(late) = inbox.expired.pop() {
            let how = (is_tls, security, limits.write_timeout);
            return refuse_late((&mut tcp, &mut session, &mut *out), late, how).await;
        }
        let deadline = if inbox.open.is_empty() {
            head_due
        } else {
            inbox.next_body_deadline(read_timeout)
        };
        let can_fast = !stopped.is_stopped()
            && inbox.open.is_empty()
            && wake.is_none()
            && deadline.is_none_or(|d| cached_tokio_now() < d);
        let read = match try_ready_read(&tcp, &mut chunk, &mut ready_streak, can_fast) {
            Some(step) => step,
            None => tokio::select! {
                biased;
                () = &mut stop_wait, if !stopped.is_stopped() => continue,
                res = read_or_wake(&mut tcp, &mut chunk, wake, deadline, &mut sleep) => res,
            },
        };
        let read = match read {
            ReadStep::Deadline if inbox.open.is_empty() => return,
            ReadStep::Deadline => {
                inbox.expire(read_timeout);
                continue;
            }
            ReadStep::Wake => {
                let flow = match session.timer(&mut out, &mut |e| inbox.take(e)) {
                    Ok(flow) => flow,
                    Err(e) => return warn("timer", &e),
                };
                if inbox.body_timed_out {
                    continue;
                }
                inbox.clear_head_due(&mut head_due);
                wake = run_settle!(flow);
                continue;
            }
            ReadStep::Read(r) => r,
        };
        let Ok(n) = read else {
            return;
        };
        if n == 0 {
            if !preface.is_empty() {
                let _ = session.ingest(&preface, &mut out, &mut |_| {});
            }
            let _ = session.ingest(&[], &mut out, &mut |_| {});
            let _ = write_batch(&mut tcp, &mut out, limits.write_timeout).await;
            return;
        }
        let mut h1_prefix = WipedVec::default();
        if first_read {
            let raw = chunk.get(..n).unwrap_or_default();
            let h2_init = if is_tls {
                first_read = false;
                None
            } else if preface.is_empty() && raw.starts_with(H2_PREFACE) {
                Some(raw)
            } else if !preface.is_empty() || H2_PREFACE.starts_with(raw) {
                append_wiped(&mut preface, raw);
                if preface.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(&preface) {
                    continue;
                }
                first_read = false;
                if preface.starts_with(H2_PREFACE) {
                    Some(preface.as_slice())
                } else {
                    h1_prefix = std::mem::take(&mut preface);
                    None
                }
            } else {
                first_read = false;
                None
            };
            if let Some(init) = h2_init {
                return Box::pin(serve_conn_h2(
                    tcp,
                    (session, out, inbox, Flow { wake, ..flow }, Some(init)),
                    (is_tls, security.clone(), limits, head_due),
                    exchange,
                    stopped.clone(),
                ))
                .await;
            }
        }
        let incoming = if h1_prefix.is_empty() {
            chunk.get(..n).unwrap_or_default()
        } else {
            h1_prefix.as_slice()
        };
        let mut off = match input.stage(incoming) {
            Ok(off) => off,
            Err(why) => return warn("ingest", why),
        };
        loop {
            let slice = input.slice(incoming, off);
            if slice.is_empty() {
                break;
            }
            let mut now = None;
            let flow = match session.ingest(slice, &mut out, &mut |e| inbox.take_inner(e, &mut now))
            {
                Ok(flow) => flow,
                Err(e) => return warn("ingest", &e),
            };
            if inbox.body_timed_out {
                continue 'conn;
            }
            inbox.clear_head_due(&mut head_due);
            let taken = flow.taken.min(slice.len());
            let stop = match input.record_taken(taken, incoming, &mut off) {
                Ok(stop) => stop,
                Err(why) => return warn("ingest", why),
            };
            wake = sooner(wake, run_settle!(flow));
            if stop {
                break;
            }
        }
        grow_read_buf(&mut chunk, n);
    }
}

/// A request whose body came too late (its next piece, or its rate) is refused 408, and its connection ends.
async fn refuse_late(
    (tcp, session, out): (&mut ConnStream, &mut Session, &mut Vec<u8>),
    stream: u64,
    (tls, security, due): (bool, &PreparedSecurity, Duration),
) {
    let mut head = Reply::new();
    let put = head
        .put_pod(g::H_STATUS, &U32Rec { value: 408, _r: 0 })
        .and_then(|()| head.put_pair(g::PAIR, "content-length", b"0"));
    if put.is_err() {
        return;
    }
    let (pieces, parts) = (t::E_HEAD | t::E_END, [head.as_bytes(), &[][..]]);
    let framed = with_stamped_head(security, tls, pieces, &parts, |parts| {
        session.emit(stream, pieces, 0, parts, out, &mut |_| {})
    });
    if let Err(why) = framed {
        return warn("refusal", &why);
    }
    if write_batch(tcp, out, due).await.is_ok() {
        hang_up(tcp, due).await;
    }
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_MAX_CONCURRENT: usize = 256;
/// Unsent output past which a connection whose write is blocked reads no more until the peer took it.
const H2_OUT_HIGH: usize = 256 * 1024;

struct H2Shared {
    session: Session,
    out: WipedVec,
    close: bool,
    wake: Option<u64>,
    taken_gen: u64,
    flushed_gen: u64,
    write_err: bool,
    /// The peer closed the connection's read side: no stream of it has a caller left to wait for.
    rd_closed: bool,
    reset_streams: BTreeSet<u64>,
    /// The streams whose queue the transport holds full (STREAM_FULL): their answers wait for STREAM_WRITABLE.
    full: BTreeSet<u64>,
    /// What each answer waits on: the batch its flush needs on the wire (`MAX`: none), and its own wakeup.
    waits: BTreeMap<u64, (u64, Rc<Notify>)>,
    /// When a stream last had bytes to write.
    progress: tokio::time::Instant,
}

impl H2Shared {
    impl_one! {
        fn drain_credits(&mut self, inbox: &mut Inbox) { for (stream, credit) in inbox.credits.drain(..) { let flow = self.session.consumed(stream, credit, &mut self.out); self.note(flow); } }
        fn note(&mut self, flow: Flow) { self.close |= flow.close; self.wake = sooner(self.wake, flow.wake); if flow.stream_at.is_some() { self.progress = cached_tokio_now(); } }
        fn control(&mut self, stream: u64, piece: u32, arg: u32) { if self.emit(stream, piece, arg, &[]).is_err() { self.close = true; } }
        /// The connection takes no more: every answer learns it.
        fn fail(&mut self) { self.write_err = true; self.wake(|_, _| true); }
        fn await_batch(&mut self, stream: u64, batch: u64) { if let Some(wait) = self.waits.get_mut(&stream) { wait.0 = batch; } }
        /// Wakes the answers `due` picks by their stream and awaited batch, and no other.
        fn wake(&self, due: impl Fn(u64, u64) -> bool) { for (stream, (batch, waiter)) in &self.waits { if due(*stream, *batch) { waiter.notify_one(); } } }
        /// Whether another read may be taken in: what waits for a task and what waits for the peer are both bounded.
        fn takes_more(&self, inbox: &Inbox) -> bool { !self.rd_closed && inbox.done.len() < H2_MAX_CONCURRENT && self.out.len() < H2_OUT_HIGH }
        /// The peer closed its side: the transport learns it, and what it still had goes to `inbox`.
        fn peer_closed(&mut self, inbox: &mut Inbox) { self.rd_closed = true; self.close |= self.feed(inbox, |session, out, on| session.ingest(&[], out, on)).is_err(); }
        /// The session's WAKE_AT has passed.
        fn wake_due(&self) -> bool { let now = busbar_plugin_sdk::host_side::refresh_mono_ns(); self.wake.is_some_and(|at| at <= now) }
    }

    /// Emits on `stream`: whether the driver has something to do for it.
    fn emit(
        &mut self,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: &[&[u8]],
    ) -> Result<bool, String> {
        let (full, waits, out) = (&mut self.full, &self.waits, &mut self.out.0);
        let on = &mut |event: Event<'_>| match event {
            Event::Full(s) => {
                full.insert(s);
            }
            Event::Writable(s) => unfill(full, waits, s),
            _ => {}
        };
        let flow = self.session.emit(stream, pieces, arg, parts, out, on)?;
        self.note(flow);
        Ok(!self.out.is_empty() || flow.wake.is_some())
    }

    /// One session call whose events `inbox` takes: the input bytes it took. A stream that is writable again, or
    /// over, leaves `full`.
    fn feed(
        &mut self,
        inbox: &mut Inbox,
        call: impl FnOnce(&mut Session, &mut Vec<u8>, &mut dyn FnMut(Event<'_>)) -> Result<Flow, String>,
    ) -> Result<usize, String> {
        let (full, waits, mut now) = (&mut self.full, &self.waits, None);
        let on = &mut |event: Event<'_>| {
            if let Event::Writable(s) | Event::Reset(s, _) = &event {
                unfill(full, waits, *s);
            }
            inbox.take_inner(event, &mut now);
        };
        let flow = call(&mut self.session, &mut self.out.0, on)?;
        self.drain_credits(inbox);
        self.note(flow);
        Ok(flow.taken)
    }
    impl_one! { fn closed_for(&self, stream: u64) -> Result<(), String> { if self.write_err || self.reset_streams.contains(&stream) { Err("connection closed".to_owned()) } else { Ok(()) } } }
}

struct H2Drop<F: FnMut()>(F);
impl<F: FnMut()> Drop for H2Drop<F> {
    impl_one! { fn drop(&mut self) { (self.0)(); } }
}

impl_one! {
    fn h2_close_guard<E: Exchange>(s: &Rc<RefCell<H2Shared>>, t: &Rc<RefCell<BTreeMap<u64, tokio::task::JoinHandle<()>>>>) -> H2Drop<impl FnMut()> { let (s, t) = (Rc::clone(s), Rc::clone(t)); H2Drop(move || { s.borrow_mut().fail(); if E::DROPPED_WITH_CALLER { for h in t.borrow().values() { h.abort(); } } }) }
    /// `stream` holds its queue full no more: its answer looks again.
    fn unfill(full: &mut BTreeSet<u64>, waits: &BTreeMap<u64, (u64, Rc<Notify>)>, stream: u64) { if full.remove(&stream) { if let Some((_, waiter)) = waits.get(&stream) { waiter.notify_one(); } } }
    async fn drain_h2_tasks<E: Exchange>(tasks: &RefCell<BTreeMap<u64, tokio::task::JoinHandle<()>>>) { let rem: Vec<_> = std::mem::take(&mut *tasks.borrow_mut()).into_values().collect(); if E::DROPPED_WITH_CALLER { for h in &rem { h.abort(); } } for h in rem { let _ = h.await; } }
}

struct H2Answer {
    shared: Rc<RefCell<H2Shared>>,
    stream: u64,
    tls: bool,
    security: Rc<PreparedSecurity>,
    flush_notify: Rc<Notify>,
    /// Told when a flush is done, or its stream writable, reset or lost.
    woken: Rc<Notify>,
    write_timeout: Duration,
    /// Since when this answer waits for its stream to be writable.
    stalled: Option<Instant>,
}

impl Respond for H2Answer {
    impl_one! {
        fn security_policy(&self) -> (Option<&str>, bool) { (if self.tls { self.security.hsts_val.as_deref() } else { None }, self.security.nosniff) }
        fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> { self.emit_stamped(pieces, arg, parts, false) }
    }

    impl_one! {
        fn emit_stamped(&mut self, pieces: u32, arg: u32, parts: &[&[u8]], head_stamped: bool) -> Result<(), String> { let run_emit = |effective: &[&[u8]]| { let mut st = self.shared.borrow_mut(); st.closed_for(self.stream)?; st.emit(self.stream, pieces, arg, effective) }; let owed = if head_stamped { run_emit(parts)? } else { with_stamped_head(&self.security, self.tls, pieces, parts, run_emit)? }; if owed { self.flush_notify.notify_one(); } Ok(()) }
        fn has_pending(&self) -> bool { let st = self.shared.borrow(); !st.out.is_empty() || st.full.contains(&self.stream) }
        fn is_gone(&self) -> bool { let st = self.shared.borrow(); st.rd_closed || st.closed_for(self.stream).is_err() }
        fn cut(&mut self) { let mut st = self.shared.borrow_mut(); if st.closed_for(self.stream).is_ok() { st.control(self.stream, t::E_RESET, 0); } drop(st); self.flush_notify.notify_one(); }
    }

    impl_one! {
        async fn cancelled(&mut self) { loop { let wait = self.woken.notified(); tokio::pin!(wait); wait.as_mut().enable(); if self.shared.borrow().closed_for(self.stream).is_err() { return; } wait.await; } }
    }

    /// Done once what was framed is on the wire and the stream takes more. A peer that keeps its stream full past the
    /// write timeout loses that stream.
    async fn flush(&mut self) -> Result<(), String> {
        let target = {
            let mut st = self.shared.borrow_mut();
            st.closed_for(self.stream)?;
            let target = st.taken_gen.saturating_add(u64::from(!st.out.is_empty()));
            st.await_batch(self.stream, target);
            target
        };
        loop {
            let wait = self.woken.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            let left = {
                let mut st = self.shared.borrow_mut();
                st.closed_for(self.stream)?;
                if st.full.contains(&self.stream) {
                    // A concurrent read may cancel a flush. Resuming it must not restart the clock.
                    let now = cached_now();
                    let since = *self.stalled.get_or_insert(now);
                    let waited = now.saturating_duration_since(since);
                    Some(self.write_timeout.saturating_sub(waited))
                } else if st.flushed_gen >= target {
                    st.await_batch(self.stream, u64::MAX);
                    self.stalled = None;
                    return Ok(());
                } else {
                    self.stalled = None;
                    None
                }
            };
            self.flush_notify.notify_one();
            let Some(left) = left else {
                wait.await;
                continue;
            };
            if within(left, wait).await.is_none() {
                let mut st = self.shared.borrow_mut();
                if st.full.remove(&self.stream) {
                    st.control(self.stream, t::E_RESET, t::RESET_STALLED);
                    st.reset_streams.insert(self.stream);
                    drop(st);
                    self.flush_notify.notify_one();
                    return Err("client write timed out".into());
                }
            }
        }
    }
}

/// Concurrent HTTP/2 connection driver on the worker's `LocalSet`: each completed stream runs in its own
/// local task while the driver continuously ingests peer frames and flushes outbound bytes without head-of-line stalls.
async fn serve_conn_h2<E: Exchange>(
    tcp: ConnStream,
    (session, out, mut inbox, flow, initial): (Session, WipedVec, Inbox, Flow, Option<&[u8]>),
    (is_tls, security, limits, mut head_due): (
        bool,
        PreparedSecurity,
        &ConnLimits,
        Option<tokio::time::Instant>,
    ),
    exchange: Arc<E>,
    stopped: LocalStop,
) {
    let security = Rc::new(security);
    let mut write_buf = WipedVec(Vec::with_capacity(2048));
    let (mut rd, mut wr) = tokio::io::split(tcp);
    let shared = Rc::new(RefCell::new(H2Shared {
        session,
        out,
        close: flow.close,
        wake: flow.wake,
        taken_gen: 0,
        flushed_gen: 0,
        write_err: false,
        rd_closed: false,
        reset_streams: BTreeSet::new(),
        full: BTreeSet::new(),
        waits: BTreeMap::new(),
        progress: cached_tokio_now(),
    }));
    let (flush_notify, done_notify) = (Rc::new(Notify::new()), Rc::new(Notify::new()));
    let active_tasks: Rc<RefCell<BTreeMap<u64, tokio::task::JoinHandle<()>>>> = Rc::default();
    let _close_guard = h2_close_guard::<E>(&shared, &active_tasks);
    let mark_resets = |inbox: &mut Inbox| {
        if inbox.resets.is_empty() {
            return;
        }
        {
            let mut st = shared.borrow_mut();
            let tasks = active_tasks.borrow();
            for stream in inbox.resets.drain(..) {
                if let Some(handle) = tasks.get(&stream) {
                    st.reset_streams.insert(stream);
                    if E::DROPPED_WITH_CALLER {
                        handle.abort();
                    }
                    st.wake(|waiting, _| waiting == stream);
                }
            }
        }
    };
    let (mut input, mut chunk, mut sleep, mut rd_eof, mut draining) = (
        InputBuf::default(),
        WipedVec(vec![0u8; READ]),
        new_timer(),
        false,
        false,
    );
    let mut idle_due: Option<tokio::time::Instant> = None;
    let spawn_ready = |inbox: &mut Inbox| {
        mark_resets(inbox);
        while active_tasks.borrow().len() < H2_MAX_CONCURRENT {
            let Some(request) = inbox.done.pop_front() else {
                break;
            };
            let stream = request.0.stream;
            let body_len = request.0.body.len();
            let (t_drop, d, ex, s_drop, held) = (
                Rc::clone(&active_tasks),
                Rc::clone(&done_notify),
                Arc::clone(&exchange),
                Rc::clone(&shared),
                Rc::clone(&inbox.accounting.held),
            );
            let woken = Rc::new(Notify::new());
            let wait = (u64::MAX, Rc::clone(&woken));
            shared.borrow_mut().waits.insert(stream, wait);
            let mut answer = H2Answer {
                shared: Rc::clone(&shared),
                stream,
                tls: is_tls,
                security: Rc::clone(&security),
                flush_notify: Rc::clone(&flush_notify),
                woken,
                write_timeout: limits.write_timeout,
                stalled: None,
            };
            let served = Rc::new(Cell::new(false));
            let returned = Rc::clone(&served);
            let guard = H2Drop(move || {
                let mut st = s_drop.borrow_mut();
                // A handler that unwound answers no more: its caller is told now, not at its own timeout.
                if !returned.get() && st.closed_for(stream).is_ok() {
                    st.control(stream, t::E_RESET, 0);
                }
                st.reset_streams.remove(&stream);
                st.waits.remove(&stream);
                drop(st);
                t_drop.borrow_mut().remove(&stream);
                held.set(held.get().saturating_sub(body_len));
                note_worker_activity();
                d.notify_one();
            });
            let handle = tokio::task::spawn_local(async move {
                let _g = guard;
                ex.serve(&request.0, &mut answer).await;
                served.set(true);
                drop(request);
                let _ = answer.flush().await;
            });
            active_tasks.borrow_mut().insert(stream, handle);
        }
    };
    let ingest = |inbox: &mut Inbox, input: &mut InputBuf, buf: &[u8]| -> Result<(), String> {
        if buf.is_empty() {
            shared.borrow_mut().peer_closed(inbox);
            return Ok(());
        }
        feed_chunks(input, buf, |slice| {
            let mut st = shared.borrow_mut();
            st.feed(inbox, |session, out, on| session.ingest(slice, out, on))
        })
    };
    let run_timer = |inbox: &mut Inbox| -> Result<(), String> {
        let mut st = shared.borrow_mut();
        st.wake = None;
        st.feed(inbox, |session, out, on| session.timer(out, on))
            .map(drop)
    };
    shared.borrow_mut().drain_credits(&mut inbox);
    if let Some(first) = initial {
        if let Err(e) = ingest(&mut inbox, &mut input, first) {
            return warn("ingest", &e);
        }
        inbox.clear_head_due(&mut head_due);
    }
    spawn_ready(&mut inbox);
    loop {
        // A body that came too late ends its own stream, never the others'.
        for late in inbox.expired.drain(..) {
            shared.borrow_mut().control(late, t::E_RESET, 0);
        }
        if !draining && stopped.is_stopped() {
            // GOAWAY: streams already sent are still answered, so reading goes on until they are.
            draining = true;
            shared.borrow_mut().control(0, t::E_CLOSE, t::CR_DRAIN);
        }
        if !shared.borrow().out.is_empty() {
            let batch = {
                let st = &mut *shared.borrow_mut();
                st.taken_gen = st.taken_gen.saturating_add(1);
                std::mem::swap(&mut st.out, &mut write_buf);
                st.taken_gen
            };
            let (began, mut fed) = (Instant::now(), Ok(()));
            let (sent, unread) = {
                let mut write = pin!(write_batch(&mut wr, &mut write_buf, limits.write_timeout));
                loop {
                    // The peer may take no more until it is read: reading goes on beside a blocked write, up to a bound.
                    let reads = fed.is_ok() && shared.borrow().takes_more(&inbox);
                    let unread = (!reads).then(Instant::now);
                    let n = tokio::select! {
                        biased;
                        sent = &mut write => break (sent, unread),
                        read = rd.read(&mut chunk), if reads => match read { Ok(n) => n, Err(e) => break (Err(e.to_string()), unread) },
                    };
                    rd_eof = n == 0;
                    fed = ingest(&mut inbox, &mut input, chunk.get(..n).unwrap_or_default())
                        .inspect_err(|e| warn("ingest", e));
                    spawn_ready(&mut inbox);
                }
            };
            if sent.is_err() || fed.is_err() {
                break;
            }
            // A body is not late for the time nothing was read, nor is a stream the peer had no chance to take.
            inbox.pause(unread.map_or(Duration::ZERO, |since: Instant| since.elapsed()));
            if write_buf.capacity() > 16 * 1024 {
                write_buf = WipedVec(Vec::with_capacity(2048));
            }
            let mut st = shared.borrow_mut();
            st.flushed_gen = batch;
            st.progress = tokio::time::Instant::now().min(st.progress + began.elapsed());
            st.wake(|stream, awaited| awaited <= batch && !st.full.contains(&stream));
            continue;
        }
        spawn_ready(&mut inbox);
        let (over, unsent) = {
            let st = shared.borrow();
            (st.close, st.session.open_streams())
        };
        let answered = active_tasks.borrow().is_empty() && inbox.done.is_empty();
        if rd_eof && !over && shared.borrow().wake_due() {
            // No read runs the timer any more, and the transport still has work.
            if let Err(e) = run_timer(&mut inbox) {
                warn("timer", &e);
                break;
            }
            tokio::task::yield_now().await;
            continue;
        }
        // A drain waits for the bodies still arriving and for every answer's last byte. A peer that closed its side
        // sends no more window, so what the transport still holds then is never sent.
        let drained = draining && inbox.open.is_empty() && unsent == 0;
        if answered && (over || rd_eof || drained) {
            return hang_up(&mut rd.unsplit(wr), limits.write_timeout).await;
        }
        inbox.clear_head_due(&mut head_due);
        // A stream not yet sent to its end keeps the connection active, while the peer takes some of it.
        let stalled = (answered && inbox.open.is_empty() && unsent > 0)
            .then(|| shared.borrow().progress.checked_add(limits.write_timeout))
            .flatten();
        let due = h2_next_deadline(
            head_due,
            &mut idle_due,
            active_tasks.borrow().len() + unsent,
            &inbox,
            limits.read_timeout,
        );
        let deadline = sooner(due, stalled);
        let can_read = !rd_eof && inbox.done.len() < H2_MAX_CONCURRENT;
        let cur_wake = shared.borrow().wake;
        let wait_done = !active_tasks.borrow().is_empty() || !inbox.done.is_empty();
        tokio::select! {
            biased;
            () = stopped.wait(), if !draining => {}
            () = flush_notify.notified() => {}
            () = done_notify.notified(), if wait_done => spawn_ready(&mut inbox),
            read = read_or_wake(&mut rd, &mut chunk, cur_wake, deadline, &mut sleep), if can_read => {
                let read = match read {
                    ReadStep::Deadline => {
                        let now = cached_tokio_now();
                        let passed = |due: Option<tokio::time::Instant>| due.is_some_and(|d| d <= now);
                        if passed(head_due.or(idle_due)) || passed(stalled) {
                            break;
                        }
                        inbox.expire(limits.read_timeout);
                        continue;
                    }
                    ReadStep::Wake => {
                        if let Err(e) = run_timer(&mut inbox) {
                            warn("timer", &e);
                            break;
                        }
                        spawn_ready(&mut inbox);
                        continue;
                    }
                    ReadStep::Read(r) => r,
                };
                let Ok(n) = read else { break };
                rd_eof = n == 0;
                if let Err(e) = ingest(&mut inbox, &mut input, chunk.get(..n).unwrap_or_default()) {
                    warn("ingest", &e);
                    break;
                }
                spawn_ready(&mut inbox);
            }
        }
    }
    drop((rd, wr));
    shared.borrow_mut().fail();
    // What was still arriving, or never began, holds its body budget no longer than the connection.
    inbox.open.clear();
    inbox.done.clear();
    drain_h2_tasks::<E>(&active_tasks).await;
}

type ConnMeta<'a> = (
    &'a [(String, Arc<Transport>)],
    &'a str,
    &'a str,
    &'a str,
    bool,
    &'a PreparedSecurity,
    Duration,
);

type Timer = Pin<Box<tokio::time::Sleep>>;

/// After one session call: its bytes are written and the requests it completed answered in order. `None`: the
/// connection is over (closed here). `Some(wake)`: it waits for its next read or for its WAKE_AT time.
async fn settle<E: Exchange>(
    (tcp, session, out): (&mut ConnStream, &mut Session, &mut Vec<u8>),
    (inbox, exchange, stopped, sleep): (&mut Inbox, &E, &LocalStop, &mut Timer),
    (upgrades, peer, local, alpn, tls, security, due): ConnMeta<'_>,
    flow: Flow,
) -> Option<(Option<u64>, bool)> {
    let (mut close, mut wake, mut answered) = (flow.close, flow.wake, false);
    for (stream, credit) in inbox.credits.drain(..) {
        let flow = session.consumed(stream, credit, out);
        (close, wake) = (close | flow.close, sooner(wake, flow.wake));
    }
    if !out.is_empty() && write_batch(tcp, out, due).await.is_err() {
        return None;
    }
    while let Some(request) = inbox.done.pop_front() {
        if answered {
            busbar_plugin_sdk::host_side::refresh_mono_ns();
        }
        answered = true;
        let mut answer = Answer {
            tcp: &mut *tcp,
            write_timeout: Some(due),
            batch_started: None,
            session: &mut *session,
            stream: request.0.stream,
            out: &mut *out,
            close: false,
            wake: None,
            upgrades,
            req_head: &request.0.head,
            peer,
            local,
            alpn,
            tls,
            security,
            stopped,
            sleep: &mut *sleep,
            upgraded: false,
            ws: None,
        };
        let body_len = request.0.body.len();
        exchange.serve(&request.0, &mut answer).await;
        close |= answer.close;
        wake = sooner(wake, answer.wake);
        let flushed = answer.flush().await;
        inbox.release_held(body_len);
        inbox.recycle(request);
        if flushed.is_err() {
            return None;
        }
    }
    if close {
        hang_up(tcp, due).await;
        return None;
    }
    Some((wake, answered))
}

enum ReadStep {
    Read(std::io::Result<usize>),
    Wake,
    Deadline,
}

fn h2_next_deadline(
    head_due: Option<tokio::time::Instant>,
    idle_due: &mut Option<tokio::time::Instant>,
    active_tasks: usize,
    inbox: &Inbox,
    read_timeout: Duration,
) -> Option<tokio::time::Instant> {
    if head_due.is_none() && active_tasks == 0 && inbox.open.is_empty() && inbox.done.is_empty() {
        idle_due.get_or_insert_with(|| cached_tokio_now() + read_timeout);
    } else {
        *idle_due = None;
    }
    sooner(
        head_due.or(*idle_due),
        inbox.next_body_deadline(read_timeout),
    )
}

impl_one! {
    /// One read of `tcp` into `chunk`, bounded by the earlier of the session's WAKE_AT time `wake` and `deadline`.
    /// A read cut short by either timer takes no bytes (tokio's read is cancel safe).
    async fn read_or_wake<S: AsyncRead + Unpin + ?Sized>(tcp: &mut S, chunk: &mut [u8], wake: Option<u64>, deadline: Option<tokio::time::Instant>, sleep: &mut Timer) -> ReadStep { let wake_at = wake.map(|at| tokio::time::Instant::from_std(busbar_plugin_sdk::host_side::mono_epoch()) + Duration::from_nanos(at)); let (target, is_deadline) = match (wake_at, deadline) { (None, None) => { let mut waited = false; let res = std::future::poll_fn(|cx| { let mut rbuf = tokio::io::ReadBuf::new(chunk); match Pin::new(&mut *tcp).poll_read(cx, &mut rbuf) { Poll::Ready(r) => { if waited { busbar_plugin_sdk::host_side::refresh_mono_ns(); } Poll::Ready(r.map(|()| rbuf.filled().len())) } Poll::Pending => { waited = true; Poll::Pending } } }).await; return ReadStep::Read(res); } (Some(w), None) => (w, false), (None, Some(d)) => (d, true), (Some(w), Some(d)) if d <= w => (d, true), (Some(w), Some(_)) => (w, false) }; if cached_tokio_now() >= target { let now = tokio::time::Instant::now(); busbar_plugin_sdk::host_side::set_mono_instant(now.into_std()); if now >= target { return if is_deadline { ReadStep::Deadline } else { ReadStep::Wake }; } } let mut waited = false; std::future::poll_fn(|cx| { let mut rbuf = tokio::io::ReadBuf::new(chunk); if let Poll::Ready(res) = Pin::new(&mut *tcp).poll_read(cx, &mut rbuf) { if waited { busbar_plugin_sdk::host_side::refresh_mono_ns(); } return Poll::Ready(ReadStep::Read(res.map(|()| rbuf.filled().len()))); } waited = true; loop { let cur = sleep.deadline(); if sleep.is_elapsed() || target < cur || target.saturating_duration_since(cur) > Duration::from_millis(250) { sleep.as_mut().reset(target); } match sleep.as_mut().poll(cx) { Poll::Ready(()) => { if sleep.deadline() < target { sleep.as_mut().reset(target); continue; } busbar_plugin_sdk::host_side::refresh_mono_ns(); return Poll::Ready(if is_deadline { ReadStep::Deadline } else { ReadStep::Wake }); } Poll::Pending => return Poll::Pending, } } }).await }
}

impl_one! {
    /// The earlier of two optional deadlines / WAKE_AT times.
    fn sooner<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> { match (a, b) { (Some(a), Some(b)) => Some(a.min(b)), _ => a.or(b) } }
}

/// The byte stream an upstream session rides: the dialled socket, or the TLS session over it.
#[cfg(test)]
trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}

#[cfg(test)]
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

/// Why an upstream was not dialled.
#[derive(Debug)]
pub enum DialError {
    /// It could not be reached: resolved, connected, its TLS handshake finished or its session begun.
    Unreachable(String),
    /// Certificate rejected by configured trust policy.
    Untrusted(String),
    /// The destination guard refused it.
    Refused(String),
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(why) | Self::Untrusted(why) | Self::Refused(why) => f.write_str(why),
        }
    }
}

impl From<String> for DialError {
    impl_one! { fn from(why: String) -> Self { Self::Unreachable(why) } }
}

/// Upstream byte stream: plain TCP inline (zero heap alloc) or boxed client TLS.
enum UpstreamWire {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamWire {
    impl_one! { fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> { match self.get_mut() { Self::Plain(s) => Pin::new(s).poll_read(cx, buf), Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf) } } }
}

impl AsyncWrite for UpstreamWire {
    impl_one! {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> { match self.get_mut() { Self::Plain(s) => Pin::new(s).poll_write(cx, buf), Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf) } }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { match self.get_mut() { Self::Plain(s) => Pin::new(s).poll_flush(cx), Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx) } }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { match self.get_mut() { Self::Plain(s) => Pin::new(s).poll_shutdown(cx), Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx) } }
    }
}

// Until when a full stream holds the caller's messages back (`full`); the events a cancelled read left, whether more
// follow them (`more`), and the failure told after them.
impl_one! { #[derive(Default)] struct UpCold { full: Option<tokio::time::Instant>, pending_events: Vec<UpEvent>, more: bool, failed: Option<String> } }

/// One upstream connection: a dialled socket (TLS over it for an `https` member) and its client transport
/// session, carrying one exchange (one stream) at a time.
pub struct Upstream {
    tcp: UpstreamWire,
    session: Session,
    out: WipedVec,
    input: InputBuf,
    chunk: WipedVec,
    chunk_hwm: usize,
    stream: u64,
    ended: bool,
    closed: bool,
    wrote_any: bool,
    refused: bool,
    write_shut: bool,
    req_at: Option<usize>,
    /// The session's WAKE_AT: its `timer` is due then (the SDK host clock).
    wake: Option<u64>,
    sleep: Timer,
    /// Cold duplex/error state (`full`, `pending_events`, deferred write `failed`), boxed off hot H1 moves.
    cold: Option<Box<UpCold>>,
    /// While a flush is owed: when the peer last took a byte of it.
    flushing: Option<Instant>,
    /// The blocked-hosts list its address was judged under.
    blocked: u64,
}

/// An upstream's wire that fails once it took no byte for `due`; `since` is when it last did.
struct Paced<'a, S> {
    wire: &'a mut S,
    since: &'a mut Instant,
    due: Duration,
    sleep: &'a mut Timer,
    late: bool,
}

impl_one! {
    impl<S> Paced<'_, S> { fn paced<T>(&mut self, cx: &mut Context<'_>, step: Poll<std::io::Result<T>>) -> Poll<std::io::Result<T>> { if step.is_pending() { self.sleep.as_mut().reset((*self.since + self.due).into()); if self.sleep.as_mut().poll(cx).is_ready() { self.late = true; return Poll::Ready(Err(std::io::ErrorKind::TimedOut.into())); } } step } }
    impl<S: AsyncWrite + Unpin> AsyncWrite for Paced<'_, S> {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> { let wrote = Pin::new(&mut *self.wire).poll_write(cx, buf); if matches!(wrote, Poll::Ready(Ok(1..))) { *self.since = Instant::now(); } self.paced(cx, wrote) }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { let flushed = Pin::new(&mut *self.wire).poll_flush(cx); self.paced(cx, flushed) }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { Pin::new(&mut *self.wire).poll_shutdown(cx) }
    }
}

/// Idle keep-alive connections held by one worker, over all its `(transport, host, port, tls, reach)` keys.
const CACHE_MAX: usize = 1024;
const CACHE_EMPTY_MAX: usize = 32;
const CACHE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
const CACHE_SWEEP_BUDGET: usize = 16;
const CACHE_IDLE_TTL: Duration = Duration::from_secs(10);
const UPSTREAM_READ: usize = 4 * 1024;
/// The longest an upstream may take no byte of a write.
const UP_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// How many timer calls hand over what a transport still holds once its peer has closed. Credit is owed no more.
const EOF_TIMERS: usize = 1024;

type CacheKey = (usize, String, u16, u64, crate::egress::Reach);
type CacheRef<'a> = (usize, &'a str, u16, u64, crate::egress::Reach);

/// Rotate keys independently of use. Within a key, probe successive idle sockets
/// without disturbing the order in which live sockets are reused.
struct Bucket {
    key: CacheKey,
    scan: usize,
    last_used: Instant,
}

struct UpstreamCache<U = Box<Upstream>> {
    buckets: VecDeque<(Bucket, VecDeque<(U, Instant)>)>,
    total: usize,
    empty_buckets: usize,
    last_sweep: Option<Instant>,
    live: fn(&mut U) -> bool,
}

impl<U> UpstreamCache<U> {
    impl_one! {
        const fn new(live: fn(&mut U) -> bool) -> Self { Self { buckets: VecDeque::new(), total: 0, empty_buckets: 0, last_sweep: None, live } }
        fn find(&self, key: CacheRef<'_>) -> Option<usize> { self.buckets.iter().position(|(b, _)| { let (t, h, p, tid, r) = &b.key; (*t, h.as_str(), *p, *tid, *r) == key }) }
        fn mark_empty(&mut self, at: usize, now: Instant) { if self.empty_buckets < CACHE_EMPTY_MAX { self.buckets[at].0.last_used = now; self.empty_buckets += 1; } else { self.buckets.remove(at); } }
        fn sweep(&mut self, now: Instant) {
            let (mut steps, mut probes) = (self.buckets.len().min(CACHE_SWEEP_BUDGET), CACHE_SWEEP_BUDGET);
            while steps > 0 && probes > 0 {
                let Some((mut bucket, mut list)) = self.buckets.pop_front() else { break; };
                steps -= 1;
                if list.is_empty() {
                    if now.saturating_duration_since(bucket.last_used) > CACHE_IDLE_TTL { self.empty_buckets = self.empty_buckets.saturating_sub(1); } else { self.buckets.push_back((bucket, list)); }
                    continue;
                }
                while probes > 0 && !list.is_empty() {
                    probes -= 1;
                    if bucket.scan >= list.len() { bucket.scan = 0; }
                    let dead = list.get_mut(bucket.scan).is_some_and(|(up, since)| now.saturating_duration_since(*since) > CACHE_IDLE_TTL || !(self.live)(up));
                    if dead { list.remove(bucket.scan); self.total -= 1; } else { bucket.scan += 1; break; }
                }
                if !list.is_empty() { self.buckets.push_back((bucket, list)); }
                else if self.empty_buckets < CACHE_EMPTY_MAX { bucket.last_used = now; self.empty_buckets += 1; self.buckets.push_back((bucket, list)); }
            }
        }
        fn evict_expired(&mut self, now: Instant) { let mut kept = VecDeque::new(); self.empty_buckets = 0; while let Some((mut bucket, mut list)) = self.buckets.pop_front() { let before = list.len(); list.retain_mut(|(up, since)| now.saturating_duration_since(*since) <= CACHE_IDLE_TTL && (self.live)(up)); self.total -= before - list.len(); if !list.is_empty() { if bucket.scan >= list.len() { bucket.scan = 0; } kept.push_back((bucket, list)); } else if now.saturating_duration_since(bucket.last_used) <= CACHE_IDLE_TTL && self.empty_buckets < CACHE_EMPTY_MAX { self.empty_buckets += 1; kept.push_back((bucket, list)); } } self.buckets = kept; }
        fn take(&mut self, key: CacheRef<'_>) -> Option<U> {
            let now = cached_now();
            if self.last_sweep.is_none_or(|t| now.saturating_duration_since(t) >= CACHE_SWEEP_INTERVAL) { self.last_sweep = Some(now); self.sweep(now); }
            let at = self.find(key)?;
            let (bucket, list) = self.buckets.get_mut(at)?;
            if list.is_empty() { return None; }
            let mut found = None;
            while let Some((mut up, since)) = list.pop_back() { self.total -= 1; if now.saturating_duration_since(since) <= CACHE_IDLE_TTL && (self.live)(&mut up) { found = Some(up); break; } }
            bucket.last_used = now;
            let became_empty = list.is_empty();
            if became_empty { self.mark_empty(at, now); }
            found
        }
        fn put(&mut self, key: CacheRef<'_>, up: U) {
            let now = cached_now();
            if self.total >= CACHE_MAX {
                if let Some(at) = self.buckets.iter().enumerate().filter_map(|(i, (_, l))| l.front().map(|u| (i, u.1))).min_by_key(|&(_, s)| s).map(|(i, _)| i) {
                    if self.buckets[at].1.pop_front().is_some() { self.total -= 1; if self.buckets[at].1.is_empty() { self.mark_empty(at, now); } }
                }
            }
            if let Some(at) = self.find(key) {
                let (bucket, list) = &mut self.buckets[at];
                let was_empty = list.is_empty();
                list.push_back((up, now)); bucket.last_used = now;
                if was_empty { self.empty_buckets = self.empty_buckets.saturating_sub(1); }
            } else {
                let key = (key.0, key.1.to_owned(), key.2, key.3, key.4);
                self.buckets.push_back((Bucket { key, scan: 0, last_used: now }, VecDeque::from([(up, now)])));
            }
            self.total += 1;
        }
    }
}

thread_local! {
    static UPSTREAM_CACHE: RefCell<UpstreamCache> = const { RefCell::new(UpstreamCache::new(|up: &mut Box<Upstream>| up.idle_alive())) };
}

impl_one! {
    fn cache_ref<'a>(t: &Transport, h: &'a str, p: u16, tls: Option<&crate::tls::Client>, r: crate::egress::Reach) -> CacheRef<'a> { (std::ptr::from_ref(t) as usize, h, p, tls.map_or(0, crate::tls::Client::id), r) }
}

/// Owned upstream session event for borrow-free `select!` in duplex relay loops.
#[derive(Debug)]
pub enum UpEvent {
    Head { end: bool, head: SecureVec },
    Body { flags: u32, bytes: SecureVec },
    Trailers(SecureVec),
    End,
    Reset(bool),
}

impl_one! {
    /// Keeps `event` owned in `events`.
    fn up_events(event: Event<'_>, events: &mut Vec<UpEvent>) { match event { Event::Head { end, head, .. } => events.push(UpEvent::Head { end, head: SecureVec::from(head.rest()) }), Event::SlabHead { end, slab, .. } => events.push(UpEvent::Head { end, head: slab_head_to_secure(slab) }), Event::Whole { end, head, body, .. } => { events.push(UpEvent::Head { end: false, head: SecureVec::from(head.rest()) }); if !body.is_empty() { events.push(UpEvent::Body { flags: 0, bytes: SecureVec::from(body) }); }; if end { events.push(UpEvent::End); } } Event::SlabWhole { end, slab, body, .. } => { events.push(UpEvent::Head { end: false, head: slab_head_to_secure(slab) }); if !body.is_empty() { events.push(UpEvent::Body { flags: 0, bytes: SecureVec::from(body) }); }; if end { events.push(UpEvent::End); } } Event::Body { flags, bytes, .. } => events.push(UpEvent::Body { flags, bytes: SecureVec::from(bytes) }), Event::Trailers { pairs, .. } => events.push(UpEvent::Trailers(SecureVec::from(pairs.rest()))), Event::End(_) => events.push(UpEvent::End), Event::Reset(_, np) => events.push(UpEvent::Reset(np)), Event::Opened(_) | Event::Upgrade(_) | Event::Leftover(_) | Event::Full(_) | Event::Writable(_) => {} } }
}

impl Upstream {
    impl_one! {
        /// Checks out a cached keep-alive connection on this worker, or dials a fresh one judged under `reach`.
        pub async fn checkout_judged(t: &Transport, h: &str, p: u16, tls: Option<&crate::tls::Client>, r: crate::egress::Reach) -> Result<(Box<Self>, bool), DialError> { match Self::take_cached(t, h, p, tls, r) { Some(up) => Ok((up, true)), None => Self::dial_judged(t, h, p, tls, r, None).await.map(|up| (up, false)) } }
        /// Synchronously checks out a warm keep-alive connection on this worker without constructing a future.
        #[must_use]
        pub fn take_cached(t: &Transport, h: &str, p: u16, tls: Option<&crate::tls::Client>, r: crate::egress::Reach) -> Option<Box<Self>> { UPSTREAM_CACHE.with(|c| c.borrow_mut().take(cache_ref(t, h, p, tls, r))) }
        /// Returns a clean, reusable upstream connection to this worker's keep-alive cache under `reach`.
        pub fn release_judged(mut self: Box<Self>, t: &Transport, h: &str, p: u16, tls: Option<&crate::tls::Client>, r: crate::egress::Reach) { if self.reusable() { self.shrink_idle(); UPSTREAM_CACHE.with(|c| c.borrow_mut().put(cache_ref(t, h, p, tls, r), self)); } }
        fn shrink_idle(&mut self) { let hwm = std::mem::take(&mut self.chunk_hwm); if self.chunk.len() > UPSTREAM_READ { return_read_buf(std::mem::take(&mut self.chunk.0), hwm); } else { let end = hwm.min(self.chunk.len()); wipe_bytes(&mut self.chunk[..end]); }; clear_wiped(&mut self.out); if self.out.capacity() > 8 * 1024 { self.out = WipedVec::default(); }; self.cold = None; }
        fn grow_chunk(&mut self) { let mut full = std::mem::replace(&mut self.chunk, take_read_sized(READ_LARGE)); return_read_buf(std::mem::take(&mut full.0), std::mem::take(&mut self.chunk_hwm)); }
        fn release_idle_bufs(&mut self) { return_read_buf(std::mem::take(&mut self.chunk.0), std::mem::take(&mut self.chunk_hwm)); self.session.release_buf(); self.out = WipedVec::default(); }
    }

    impl_one! {
        /// Whether this connection completed its exchange cleanly and can carry another request.
        pub fn reusable(&self) -> bool { !self.closed && self.ended && self.input.is_empty() && self.out.is_empty() && self.flushing.is_none() }
        /// Reusable, judged under the blocked-hosts list in force, and its peer has not closed it while idle (a FIN, a TLS
        /// close_notify or a stray byte ends it).
        fn idle_alive(&mut self) -> bool { self.reusable() && self.blocked == crate::needs::blocked_generation() && Self::wire_open(&mut self.tcp) }
        /// One non-blocking read finds nothing waiting: the peer still holds the connection open.
        fn wire_open<W: AsyncRead + Unpin + ?Sized>(wire: &mut W) -> bool { Pin::new(wire).poll_read(&mut Context::from_waker(std::task::Waker::noop()), &mut tokio::io::ReadBuf::new(&mut [0u8; 1])).is_pending() }
        /// Gives the peer back the credit of `n` body bytes handed over.
        fn credit(&mut self, n: u64) { if n > 0 { let flow = self.session.consumed(self.stream, n, &mut self.out); self.apply_flow(flow); } }
        fn apply_flow(&mut self, flow: Flow) { self.wake = sooner(self.wake, flow.wake); self.closed |= flow.close || flow.no_new; self.wrote_any |= flow.wrote_stream; if !self.wrote_any { self.req_at = self.req_at.or(flow.stream_at); } }
        /// Whether the upstream transport session declared `S_MULTIPLEX`.
        #[must_use]
        pub fn is_multiplex(&self) -> bool { self.session.multiplex() }
        /// Whether any wire bytes for the current request have been submitted to the socket.
        pub fn wrote_any(&self) -> bool { self.wrote_any }
    }

    /// Dials `host:port` under `reach` (with optional explicit wire protocol `h2c`/`h2`).
    /// The connection is boxed: it stays where it is while its handle moves between an exchange and the cache.
    pub async fn dial_judged(
        transport: &Transport,
        host: &str,
        port: u16,
        tls: Option<&crate::tls::Client>,
        reach: crate::egress::Reach,
        proto: Option<&str>,
    ) -> Result<Box<Self>, DialError> {
        // Bound dial + TLS handshake so a blackholed upstream cannot exhaust the full request timeout.
        let until = Instant::now() + Duration::from_secs(10);
        let blocked = crate::needs::blocked_generation();
        let dial = async {
            let socket = crate::needs::judged_dial(host, port, reach, tls.is_some(), until).await?;
            Self::over(transport, host, socket, tls, proto).await
        };
        let late = |_| DialError::Unreachable("connect and TLS handshake took over 10 s".into());
        let up = tokio::time::timeout_at(until.into(), dial)
            .await
            .map_err(late)??;
        Ok(Box::new(Self { blocked, ..up }))
    }

    /// A client session over `socket`, secured with `tls` against `host`.
    pub async fn over(
        transport: &Transport,
        host: &str,
        socket: tokio::net::TcpStream,
        tls: Option<&crate::tls::Client>,
        proto: Option<&str>,
    ) -> Result<Self, DialError> {
        let peer = socket
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_default();
        let p = proto.unwrap_or_default();
        let (alpn, mut tcp): (String, UpstreamWire) = match tls {
            Some(client) => {
                let offered = (!p.is_empty() && p != "h2c").then(|| client.with_alpn(p));
                match crate::tls::connect(offered.as_ref().unwrap_or(client), host, socket).await {
                    Ok(s) => {
                        let negotiated = s.get_ref().1.alpn_protocol();
                        if p == "h2" && negotiated != Some(b"h2".as_slice()) {
                            return Err(DialError::Unreachable(
                                "TLS peer did not negotiate ALPN h2".into(),
                            ));
                        }
                        (alpn_str(negotiated, p), UpstreamWire::Tls(Box::new(s)))
                    }
                    Err(f) if f.untrusted => return Err(DialError::Untrusted(f.why)),
                    Err(f) => return Err(DialError::Unreachable(f.why)),
                }
            }
            None => (cleartext_alpn(p).to_owned(), UpstreamWire::Plain(socket)),
        };
        let mut out = WipedVec::default();
        let conn = Conn {
            role: ROLE_CLIENT,
            flags: if tls.is_some() { t::CONN_TLS } else { 0 },
            peer: &peer,
            alpn: &alpn,
            ..Conn::default()
        };
        let (session, flow) = Session::begin(transport, &conn, &mut out, &mut |_| {})?;
        write(&mut tcp, &mut out).await?;
        Ok(Self {
            tcp,
            session,
            out,
            input: InputBuf::default(),
            chunk: WipedVec::default(),
            chunk_hwm: 0,
            stream: 0,
            ended: false,
            closed: flow.close || flow.no_new,
            wrote_any: false,
            refused: false,
            write_shut: false,
            req_at: None,
            wake: flow.wake,
            sleep: new_timer(),
            cold: None,
            flushing: None,
            blocked: crate::needs::blocked_generation(),
        })
    }

    // Drains `out` (the TLS flush included); a peer that takes no byte of it for `due` closes the connection.
    // What the upstream said before a write that failed is handed over first, the failure at the next call.
    impl_one! {
        async fn flush_within(&mut self, due: Duration) -> Result<(), String> { if self.write_shut { clear_wiped(&mut self.out); return Ok(()); }; if self.out.is_empty() && self.flushing.is_none() { return Ok(()); } let (held, mut sent, mut late) = (self.out.len(), None, false); if held > 0 { let track = Some((&mut self.req_at, &mut self.wrote_any)); sent = try_write_now_to(&mut self.tcp, &mut self.out, track); }; if sent.is_none() { if self.out.len() < held { self.flushing = Some(Instant::now()); } let track = Some((&mut self.req_at, &mut self.wrote_any)); let mut wire = Paced { wire: &mut self.tcp, since: self.flushing.get_or_insert_with(Instant::now), due, sleep: &mut self.sleep, late: false }; let wrote = write_pending_to(&mut wire, &mut self.out, track).await; late = wire.late; sent = Some(if late { Err("upstream write timed out".into()) } else { wrote }); } self.flushing = None; if self.out.is_empty() && self.out.capacity() > READ_LARGE { self.out = WipedVec::default(); } let res = sent.unwrap_or(Ok(())); if res.is_err() { self.closed = true; if self.wrote_any && !late { clear_wiped(&mut self.out); self.write_shut = true; return Ok(()); } } res }
        async fn events_step(&mut self, deadline: Option<tokio::time::Instant>) -> Result<Option<(bool, Vec<UpEvent>)>, String> { if let Some(cold) = self.cold.as_deref_mut() { if !cold.pending_events.is_empty() { let more = cold.more; return Ok(Some((more, std::mem::take(&mut cold.pending_events)))); }; if let Some(why) = cold.failed.take() { return Err(why); } } self.flush_out().await?; let mut events = Vec::new(); let full = self.cold.as_deref().and_then(|c| c.full).filter(|at| *at > tokio::time::Instant::now()); let more = self.read_step(sooner(deadline, full), &mut |event| up_events(event, &mut events)).await?; if more.is_none() && full.is_some_and(|at| at <= tokio::time::Instant::now()) { return Ok(Some((true, events))); } let cold = self.cold.get_or_insert_with(Default::default); cold.pending_events = events; cold.more = more.unwrap_or(true); if let Err(why) = self.flush_out().await { let cold = self.cold.get_or_insert_with(Default::default); if cold.pending_events.is_empty() { return Err(why); } cold.failed = Some(why); let events = std::mem::take(&mut cold.pending_events); return Ok(Some((!self.ended, events))); } let events = self.cold.as_deref_mut().map_or_else(Vec::new, |c| std::mem::take(&mut c.pending_events)); Ok(more.map(|more| (more, events))) }
    }

    impl_one! {
        /// True when the transport refused to frame the request before writing to the socket.
        #[must_use]
        pub fn refused(&self) -> bool { self.refused } pub fn paused(&self) -> bool { self.cold.as_deref().and_then(|c| c.full).is_some_and(|at| at > tokio::time::Instant::now()) }
        fn emit_open_sync(&mut self, bits: u32, parts: &[&[u8]]) -> Result<bool, String> { (self.ended, self.stream, self.wrote_any, self.refused, self.write_shut, self.req_at) = (false, 0, false, false, false, None); let (mut opened, mut tried) = (None, false); let flow = if let UpstreamWire::Plain(tcp) = &self.tcp { if self.out.is_empty() { self.session.emit_direct(0, bits, 0, parts, &mut self.out, |iov, public| { tried = true; try_write_vectored_plain(tcp, iov, public) }, &mut |e| { if let Event::Opened(stream) = e { opened = Some(stream); } }).inspect_err(|_| { self.closed = true; self.refused = !tried; })? } else { self.session.emit(0, bits, 0, parts, &mut self.out, &mut |e| { if let Event::Opened(stream) = e { opened = Some(stream); } }).inspect_err(|_| self.refused = !self.wrote_any)? } } else { self.session.emit(0, bits, 0, parts, &mut self.out, &mut |e| { if let Event::Opened(stream) = e { opened = Some(stream); } }).inspect_err(|_| self.refused = !self.wrote_any)? }; self.apply_flow(flow); self.stream = opened.ok_or("the upstream dial opened no stream")?; Ok(self.out.is_empty()) }
        /// Synchronously frames and directly writes one coalesced request (`HEAD | [BODY |] END`); returns `Ok(true)` if fully sent, `Ok(false)` if `flush_pending()` must drain remaining bytes.
        pub fn try_send_now(&mut self, head: &[u8], body: &[u8]) -> Result<bool, String> { if body.is_empty() { self.emit_open_sync(t::E_HEAD | t::E_END, &[head, &[]]) } else { self.emit_open_sync(t::E_HEAD | t::E_BODY | t::E_END, &[head, body, &[]]) } }
        /// Drains any unsent bytes left after [`Self::try_send_now`] returned `Ok(false)`.
        pub async fn flush_pending(&mut self) -> Result<(), String> { self.flush_out().await }
        async fn emit_open(&mut self, bits: u32, parts: &[&[u8]]) -> Result<(), String> { if self.emit_open_sync(bits, parts)? { Ok(()) } else { self.flush_out().await } }
        async fn emit_on(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> { let mut full = None; let flow = self.session.emit(self.stream, pieces, arg, parts, &mut self.out, &mut |e| match e { Event::Full(_) => full = Some(true), Event::Writable(_) => full = Some(false), _ => {} })?; self.apply_flow(flow); if let Some(full) = full { let cold = self.cold.get_or_insert_with(Default::default); cold.full = full.then(|| cold.full.unwrap_or_else(|| tokio::time::Instant::now() + UP_WRITE_TIMEOUT / 3)); } self.flush_out().await }
        /// Reads once bounded by `deadline`, reusing this upstream's internal `Sleep` timer (`Ok(None)` on deadline).
        pub async fn read_until<F: FnMut(Event<'_>) + ?Sized>(&mut self, deadline: Option<tokio::time::Instant>, on: &mut F) -> Result<Option<bool>, String> { self.read_until_coalesced(deadline, false, on).await }
        /// Coalescing counterpart of [`Self::read_until`]: when `coalesce` is true, adjacent `Head + Body [+ End]`
        /// items for this stream arrive as a single [`Event::Whole`].
        pub async fn read_until_coalesced<F: FnMut(Event<'_>) + ?Sized>(&mut self, deadline: Option<tokio::time::Instant>, coalesce: bool, on: &mut F) -> Result<Option<bool>, String> { let more = self.read_step_inner(deadline, coalesce, on).await?; self.flush_out().await?; Ok(more) }
    }

    impl_one! {
        /// Opens a stream with `E_HEAD` alone (leaving request body / message stream open).
        pub async fn open(&mut self, head: &[u8]) -> Result<(), String> { self.emit_open(t::E_HEAD, &[head]).await }
        /// Sends one body chunk or framed message (`flags` = MSG_* for message transports, 0 for streams).
        pub async fn send_body(&mut self, flags: u32, bytes: &[u8]) -> Result<(), String> { self.emit_on(t::E_BODY, flags, &[bytes]).await }
        /// Ends the open request body cleanly (`E_END`).
        pub async fn end_stream(&mut self) -> Result<(), String> { self.emit_on(t::E_END, 0, &[&[]]).await }
        /// Sends one request in a single coalesced `emit` (`HEAD | [BODY |] END`).
        pub async fn send(&mut self, head: &[u8], body: &[u8]) -> Result<(), String> { if body.is_empty() { self.emit_open(t::E_HEAD | t::E_END, &[head, &[]]).await } else { self.emit_open(t::E_HEAD | t::E_BODY | t::E_END, &[head, body, &[]]).await } }
        async fn flush_out(&mut self) -> Result<(), String> { self.flush_within(UP_WRITE_TIMEOUT).await }
        /// Reads one chunk and returns owned [`UpEvent`]s without borrowing caller/relay state during the await.
        /// Cancellation-safe under `tokio::select!`: events are buffered on `self` before any write flush.
        pub async fn read_events(&mut self) -> Result<(bool, Vec<UpEvent>), String> { self.events_step(None).await.map(Option::unwrap_or_default) }
        /// [`Self::read_events`] bounded by `deadline`: `Ok(None)` once it passes with nothing read (the connection stays open).
        pub async fn read_events_until(&mut self, deadline: tokio::time::Instant) -> Result<Option<(bool, Vec<UpEvent>)>, String> { self.events_step(Some(deadline)).await }
    }

    impl_one! {
        /// Sends `E_CLOSE` with `reason` (CR_*) on stream 0 and closes the connection.
        pub async fn close(&mut self, reason: u32) { let _ = self.session.emit(0, t::E_CLOSE, reason, &[], &mut self.out, &mut |_| {}); self.closed = true; let _ = within(Duration::from_secs(1), self.flush_within(Duration::from_secs(1))).await; }
        /// Resets the open upstream stream (`E_RESET`) without `E_END` (for `UP_CUT`).
        pub async fn cut(&mut self) { if self.stream != 0 { let _ = self.session.emit(self.stream, t::E_RESET, 0, &[], &mut self.out, &mut |_| {}); } self.closed = true; let _ = within(Duration::from_secs(1), self.flush_within(Duration::from_secs(1))).await; }
        /// Reads once (or runs the session's `timer` once its WAKE_AT passes first) and hands the session's events to `on`. False once the answer ended or the far end closed.
        pub async fn read<F: FnMut(Event<'_>) + ?Sized>(&mut self, on: &mut F) -> Result<bool, String> { let more = self.read_step(None, on).await?.unwrap_or(false); self.flush_out().await?; Ok(more) }
        async fn read_step<F: FnMut(Event<'_>) + ?Sized>(&mut self, deadline: Option<tokio::time::Instant>, on: &mut F) -> Result<Option<bool>, String> { self.read_step_inner(deadline, false, on).await }
        async fn read_step_inner<F: FnMut(Event<'_>) + ?Sized>(&mut self, deadline: Option<tokio::time::Instant>, coalesce: bool, on: &mut F) -> Result<Option<bool>, String> { if self.chunk.is_empty() { self.chunk = take_read_buf(); } let read = read_or_wake(&mut self.tcp, &mut self.chunk, if self.write_shut { None } else { self.wake }, deadline, &mut self.sleep).await; let stream = self.stream; let (mut ended, mut reset) = (self.ended, false); let mut credits = 0u64; let mut seen = |event: Event<'_>| { match &event { Event::Body { stream: s, bytes, .. } if *s == stream => credits = credits.saturating_add(bytes.len() as u64), Event::Whole { stream: s, end, body, .. } | Event::SlabWhole { stream: s, end, body, .. } if *s == stream => { credits = credits.saturating_add(body.len() as u64); if *end { ended = true; } } _ => {} } if matches!(event, Event::End(s) | Event::Reset(s, _) if s == stream) || matches!(event, Event::Head { stream: s, end: true, .. } | Event::SlabHead { stream: s, end: true, .. } if s == stream) { ended = true; } reset |= matches!(event, Event::Reset(s, _) if s == stream); if let Event::Writable(_) = event { if let Some(cold) = self.cold.as_deref_mut() { cold.full = None; } } on(event); }; let read = match read { ReadStep::Deadline => return Ok(None), ReadStep::Wake => { self.wake = None; let flow = self.session.timer(&mut self.out, &mut seen)?; self.ended = ended; self.closed |= reset; self.apply_flow(flow); if !flow.close { self.credit(credits); } return Ok(Some(!self.ended && !flow.close)); } ReadStep::Read(r) => r }; let n = read.map_err(|e| { self.closed = true; format!("read: {e}") })?; if n == 0 { self.closed = true; let mut flow = self.session.ingest(&[], &mut self.out, &mut seen)?; for _ in 0..EOF_TIMERS { if !self.wrote_any { self.req_at = self.req_at.or(flow.stream_at); }; if flow.close || flow.wake.is_none_or(|at| at > busbar_plugin_sdk::host_side::refresh_mono_ns()) { break; } flow = self.session.timer(&mut self.out, &mut seen)?; } (self.ended, self.wake) = (ended, None); return Ok(Some(false)); } self.chunk_hwm = self.chunk_hwm.max(n); let mut closed = false; let (session, out, wake) = (&mut self.session, &mut *self.out, &mut self.wake); let mut req_at = self.req_at; feed_chunks(&mut self.input, self.chunk.get(..n).unwrap_or_default(), |slice| { let flow = if coalesce { session.ingest_coalesced(slice, out, &mut seen)? } else { session.ingest(slice, out, &mut seen)? }; *wake = sooner(*wake, flow.wake); req_at = req_at.or(flow.stream_at); closed |= flow.close || flow.no_new; Ok::<usize, String>(flow.taken) })?; if !self.wrote_any { self.req_at = req_at; }; if n == self.chunk.len() && n < READ_LARGE && !(ended || closed || reset) { self.grow_chunk(); }; self.credit(credits); self.ended = ended; self.closed |= closed || reset; Ok(Some(!self.ended)) }
    }
}

static SHUTDOWN_TRIGGER: std::sync::LazyLock<tokio::sync::Notify> =
    std::sync::LazyLock::new(tokio::sync::Notify::new);

/// Set by one more stop signal once [`until_signal`] has returned: the waits of the shutdown end at once.
static DRAIN_CUT: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::Sender::new(false));

/// Waits `delay` while the listeners serve on; one more stop signal ends the wait.
pub fn pause(delay: Duration) {
    let until = Instant::now() + delay;
    while !*DRAIN_CUT.borrow() && Instant::now() < until {
        let left = until.saturating_duration_since(Instant::now());
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
}

/// Blocks until SIGTERM, SIGINT, or [`request_shutdown`]. `ready` runs once the handlers are installed, so a signal
/// sent after it has returned is never the default (fatal) action.
pub fn until_signal(ready: impl FnOnce() -> Result<(), Refusal>) -> Result<(), Refusal> {
    let fatal = |why: String| Refusal::new(BOOT_FATAL, why);
    let runtime = crate::rt::current_thread()
        .map_err(|e| fatal(format!("cannot start the control runtime: {e}")))?;
    let stopped: Result<Signals, Refusal> = runtime.block_on(async move {
        let mut signals =
            Signals::new().map_err(|e| fatal(format!("cannot watch for signals: {e}")))?;
        let shutdown = SHUTDOWN_TRIGGER.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();
        ready()?;
        tokio::select! {
            () = signals.recv() => {}
            () = &mut shutdown => {}
        }
        Ok(signals)
    });
    // The same handlers watch on, so a second signal is never missed; without the thread the drain runs its course.
    let mut signals = stopped?;
    let watch = move || {
        runtime.block_on(signals.recv());
        DRAIN_CUT.send_replace(true);
    };
    let watcher = std::thread::Builder::new().name("busbar-signal".into());
    let _ = watcher.spawn(watch);
    Ok(())
}

/// Completes on the next process stop signal (SIGTERM/SIGINT on Unix; CTRL_C, CTRL_BREAK, CTRL_CLOSE or CTRL_SHUTDOWN on
/// Windows).
pub async fn wait_signal() -> std::io::Result<()> {
    let mut signals = Signals::new()?;
    signals.recv().await;
    Ok(())
}

#[cfg(unix)]
struct Signals(tokio::signal::unix::Signal, tokio::signal::unix::Signal);

#[cfg(unix)]
impl Signals {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Self(
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
        ))
    }

    async fn recv(&mut self) {
        tokio::select! {
            _ = self.0.recv() => {}
            _ = self.1.recv() => {}
        }
    }
}

#[cfg(not(unix))]
impl_one! {
    use tokio::signal::windows as win;
    struct Signals(win::CtrlC, win::CtrlBreak, win::CtrlClose, win::CtrlShutdown);
    impl Signals {
        fn new() -> std::io::Result<Self> { Ok(Self(win::ctrl_c()?, win::ctrl_break()?, win::ctrl_close()?, win::ctrl_shutdown()?)) }
        async fn recv(&mut self) { tokio::select! { _ = self.0.recv() => {} _ = self.1.recv() => {} _ = self.2.recv() => {} _ = self.3.recv() => {} } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_activity_reclaims_idle_connections_on_other_hosts_below_capacity() {
        let mut cache = UpstreamCache::new(|alive: &mut bool| *alive);
        let cold = (1, "cold.test", 443, 0, crate::egress::Reach::Public);
        let hot = (1, "hot.test", 443, 0, crate::egress::Reach::Public);
        cache.put(cold, true);
        cache.put(cold, true);
        let (_, idle) = cache.buckets.iter_mut().next().expect("cold host");
        let mut entries = idle.iter_mut();
        entries.next().expect("old").1 = Instant::now() - CACHE_IDLE_TTL - Duration::from_secs(1);
        entries.next().expect("closed").0 = false;
        for _ in 0..8 {
            cache.put(hot, true);
            assert_eq!(cache.take(hot), Some(true));
        }
        assert_eq!(cache.total, 0);
    }

    #[test]
    fn upstream_cache_holds_full_concurrency_burst_without_evicting() {
        let mut cache = UpstreamCache::new(|alive: &mut bool| *alive);
        let key = |host| (1, host, 443, 0, crate::egress::Reach::Public);
        for host in ["a.test", "b.test"].repeat(32) {
            cache.put(key(host), true);
        }
        let taken = |host| std::iter::from_fn(|| cache.take(key(host))).count();
        assert_eq!(["a.test", "b.test"].map(taken), [32, 32]);
    }

    #[test]
    fn upstream_cache_evicts_a_peer_closed_idle_connection_and_returns_a_live_one() {
        let mut cache: UpstreamCache<Box<dyn Wire>> =
            UpstreamCache::new(|w: &mut Box<dyn Wire>| Upstream::wire_open(&mut **w));
        let key = (1, "upstream.test", 443, 0, crate::egress::Reach::Public);
        let (alive, _alive_peer) = tokio::io::duplex(64);
        let (dying, dying_peer) = tokio::io::duplex(64);
        cache.put(key, Box::new(alive));
        cache.put(key, Box::new(dying));
        assert_eq!(cache.total, 2, "both were open when pooled");
        drop(dying_peer);
        let (closed, closed_peer) = tokio::io::duplex(64);
        drop(closed_peer);
        cache.put(key, Box::new(closed));
        assert_eq!(
            cache.total, 3,
            "put skips wire_open probe and defers liveness to checkout"
        );
        let mut got = cache.take(key).expect("the live connection is returned");
        assert!(
            Upstream::wire_open(&mut *got),
            "the returned connection is open"
        );
        assert_eq!(
            cache.total, 0,
            "peer-closed sockets were evicted on checkout, not returned"
        );
        assert!(
            cache.take(key).is_none(),
            "nothing peer-closed is left to hand out"
        );
    }

    #[test]
    fn a_peer_that_stops_reading_is_closed_at_the_write_timeout() {
        crate::rt::current_thread()
            .expect("runtime")
            .block_on(async {
                let (mut writer, mut reader) = tokio::io::duplex(1);
                let mut bytes = vec![1; 8];
                let due = Duration::from_millis(20);
                let result = within(
                    Duration::from_secs(1),
                    write_batch(&mut writer, &mut bytes, due),
                )
                .await;
                assert_eq!(
                    result.expect("bounded").expect_err("timeout"),
                    "client write timed out"
                );
                drop(writer);
                let mut received = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut received)
                    .await
                    .expect("EOF");
                assert_eq!(received, [1]);
            });
    }

    /// A client session of the stub transport over a loopback socket, and the peer's end of it.
    pub(super) async fn stub_upstream(transport: &Transport) -> (Box<Upstream>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let socket = TcpStream::connect(addr).await.expect("connect");
        let (peer, _) = listener.accept().await.expect("accept");
        let up = Upstream::over(transport, "localhost", socket, None, None)
            .await
            .expect("a session");
        (Box::new(up), peer)
    }

    #[test]
    fn an_upstream_that_stops_reading_is_closed_at_the_write_deadline() {
        let transport = crate::instance::test_stub::opened("stalled-upstream");
        let rt = crate::rt::current_thread().expect("runtime");
        rt.block_on(async {
            let (mut up, _peer) = stub_upstream(&transport).await;
            // More than the loopback socket buffers hold, so the write parks on a full window.
            up.out = WipedVec(vec![0; 64 * 1024 * 1024]);
            let flush = up.flush_within(Duration::from_millis(50));
            let sent = within(Duration::from_secs(20), flush).await;
            assert_eq!(
                sent.expect("bounded").expect_err("a stalled peer"),
                "upstream write timed out"
            );
            assert!(up.closed, "a timed out connection is closed");
            up.ended = true;
            clear_wiped(&mut up.out);
            assert!(!up.reusable(), "and never pooled, its exchange over or not");
        });
    }

    #[test]
    fn read_events_until_answers_none_at_its_deadline_and_keeps_the_connection() {
        let transport = crate::instance::test_stub::opened("quiet-upstream");
        let rt = crate::rt::current_thread().expect("runtime");
        rt.block_on(async {
            let (mut up, mut peer) = stub_upstream(&transport).await;
            let soon = tokio::time::Instant::now() + Duration::from_millis(20);
            let quiet = within(Duration::from_secs(20), up.read_events_until(soon)).await;
            assert!(quiet.expect("bounded").expect("no error").is_none());
            assert!(!up.closed, "a deadline does not close the connection");
            peer.write_all(b"x").await.expect("write");
            let later = tokio::time::Instant::now() + Duration::from_secs(20);
            let read = up.read_events_until(later).await.expect("no error");
            let (more, events) = read.expect("the peer's bytes came first");
            assert!(more && events.is_empty());
        });
    }

    #[test]
    fn a_slow_reader_cannot_extend_the_write_deadline_with_partial_progress() {
        crate::rt::current_thread().expect("runtime").block_on(async {
            let (mut writer, mut reader) = tokio::io::duplex(1);
            let mut bytes = vec![1; 128];
            let due = Duration::from_millis(150);
            let drain = async {
                while tokio::io::AsyncReadExt::read_u8(&mut reader).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            let result = tokio::select! {
                result = write_batch(&mut writer, &mut bytes, due) => result,
                () = drain => panic!("writer closed early"),
                () = tokio::time::sleep(due * 4) => panic!("partial writes renewed the deadline"),
            };
            assert_eq!(result.expect_err("deadline"), "client write timed out");
            assert!(!bytes.is_empty() && bytes.len() < 127, "partial progress");
        });
    }

    #[test]
    fn write_flushes_buffered_stream_after_draining_bytes() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct RecordingSink {
            written: Vec<u8>,
            flushes: usize,
        }

        impl AsyncWrite for RecordingSink {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let take = buf.len().min(4);
                self.written.extend_from_slice(&buf[..take]);
                Poll::Ready(Ok(take))
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let rt = crate::rt::current_thread().expect("rt");
        rt.block_on(async {
            let mut sink = RecordingSink {
                written: Vec::new(),
                flushes: 0,
            };
            let mut out = b"hello world".to_vec();
            write(&mut sink, &mut out).await.expect("write succeeds");
            assert!(out.is_empty());
            assert_eq!(sink.written, b"hello world");
            assert_eq!(sink.flushes, 1, "write must flush buffered TLS writes");
        });
    }

    #[test]
    fn security_headers_stamp_nosniff_and_hsts_over_tls_only() {
        let policy = SecurityHeaders {
            hsts: Some(Arc::from("max-age=63072000; includeSubDomains; preload")),
            nosniff: true,
        };
        let prep = PreparedSecurity::new(&policy);
        let stamp = |head: &[u8], tls: bool| {
            with_stamped_head(&prep, tls, t::E_HEAD, &[head], |parts| {
                (parts[0] != head).then(|| parts[0].to_vec())
            })
        };
        let mut head = Reply::new();
        head.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .expect("status");
        let plain = stamp(head.as_bytes(), false).expect("stamped");
        let pairs: Vec<_> = Records::new(&plain)
            .flatten()
            .filter_map(|r| (r.tag == g::PAIR).then(|| r.pair().ok()).flatten())
            .collect();
        assert_eq!(
            pairs,
            vec![("x-content-type-options", b"nosniff".as_slice())]
        );
        let secured = stamp(head.as_bytes(), true).expect("stamped");
        let pairs: Vec<_> = Records::new(&secured)
            .flatten()
            .filter_map(|r| (r.tag == g::PAIR).then(|| r.pair().ok()).flatten())
            .collect();
        assert_eq!(
            pairs,
            vec![
                (
                    "strict-transport-security",
                    b"max-age=63072000; includeSubDomains; preload".as_slice()
                ),
                ("x-content-type-options", b"nosniff".as_slice()),
            ]
        );
        assert!(stamp(&secured, true).is_none());
        let mut switching = Reply::new();
        switching
            .put_pod(g::H_STATUS, &U32Rec { value: 101, _r: 0 })
            .expect("101");
        assert!(stamp(switching.as_bytes(), true).is_none());
    }

    #[test]
    fn inbox_honors_custom_max_body_above_32mib_and_default_caps_at_32mib() {
        let chunk = vec![b'a'; 1024 * 1024];
        let mut custom = Inbox {
            max_body: 40 * 1024 * 1024,
            ..Inbox::default()
        };
        custom.take(Event::Head {
            stream: 1,
            end: false,
            head: Records::new(&[]),
        });
        for _ in 0..35 {
            custom.take(Event::Body {
                stream: 1,
                flags: 0,
                bytes: &chunk,
            });
        }
        custom.take(Event::End(1));
        let req = custom.done.pop_front().expect("request completed");
        assert!(!req.over, "35 MiB body must pass under 40 MiB cap");
        assert_eq!(req.body.len(), 35 * 1024 * 1024);

        let mut def = Inbox::default();
        def.take(Event::Head {
            stream: 2,
            end: false,
            head: Records::new(&[]),
        });
        for _ in 0..33 {
            def.take(Event::Body {
                stream: 2,
                flags: 0,
                bytes: &chunk,
            });
        }
        def.take(Event::End(2));
        let req2 = def.done.pop_front().expect("default request completed");
        assert!(req2.over, "33 MiB body must be capped under default 32 MiB");
        assert_eq!(custom.open_body_bytes, 0);
        assert_eq!(def.open_body_bytes, 0);
        assert_eq!(
            custom.credits,
            vec![(1, 35 * 1024 * 1024)],
            "consecutive body chunks on same stream must coalesce credits"
        );
    }

    #[test]
    fn feed_chunks_buffers_partial_frames_and_drains_complete_frames() {
        let mut input = InputBuf::default();
        let mut seen = Vec::new();
        let take4 = |seen: &mut Vec<Vec<u8>>, slice: &[u8]| -> Result<usize, String> {
            if slice.len() < 4 {
                return Ok(0);
            }
            seen.push(slice[..4].to_vec());
            Ok(4)
        };
        feed_chunks(&mut input, b"ab", |s| take4(&mut seen, s)).expect("ok");
        assert!(seen.is_empty());
        assert_eq!(input.buf.as_slice(), b"ab");
        feed_chunks(&mut input, b"cdefghij", |s| take4(&mut seen, s)).expect("ok");
        assert_eq!(seen, vec![b"abcd".to_vec(), b"efgh".to_vec()]);
        assert_eq!(input.buf.as_slice(), b"ij");
    }
}

#[cfg(test)]
#[path = "carriers_tests.rs"]
mod carriers_tests;
