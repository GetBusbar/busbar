// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `MemIo`: the in-plugin executor and byte pipes for hyper and h2, with the labels of the one output shape.
//!
//! One connection's world with no sockets, no threads and no clock of its own: bytes arrive through `feed`,
//! tasks run inside `run` with the time the caller states, and what the tasks wrote leaves through `flush` as
//! WIRE_PART, WIRE_SEALED and WIRE_END records, each run under the label its serializer stated when it encoded
//! it ([`MemLabels`]). Nothing is reserved at `new`, no capacity is taken, and no state is kept per message.
//! Wakers, tasks and timers never cross the boundary. No `unsafe`: the task wakers are `std::task::Wake`, the
//! read side fills hyper's cursor with `put_slice`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use crate::memio::labels::{Ended, Label, Queue, Shape};
use crate::memio::records::{PART_MAX, RecordPut, WIRE_CONTROL, WireEnd, WirePart, WireSealed};
use crate::secure::SecureVec;

type Task = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// A poisoned lock only means a task panicked mid-poll; the state under it is still plain data.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The largest block a thread keeps for its next pipe, and how many it keeps: 64 KiB at most.
const SPARE_BLOCK: usize = 16 * 1024;
const SPARES: usize = 4;

thread_local! {
    /// The blocks emptied pipes gave back, wiped: the next message on this thread takes one of them.
    static SPARE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// The smallest spare block with room for `len` bytes.
fn spare(len: usize) -> Option<Vec<u8>> {
    let find = |spares: &RefCell<Vec<Vec<u8>>>| {
        let mut spares = spares.try_borrow_mut().ok()?;
        let fits = spares
            .iter()
            .enumerate()
            .filter(|(_, b)| b.capacity() >= len);
        let at = fits.min_by_key(|(_, b)| b.capacity()).map(|(at, _)| at)?;
        Some(spares.swap_remove(at))
    };
    SPARE.try_with(find).ok().flatten()
}

/// A pipe that holds no block takes one of exactly the `len` bytes it is about to be given: a conn carries
/// one small message at a time, and the block goes once the bytes are read or written out, so nothing is
/// zeroed or held past them. The memory is a spare block's where the thread has one with the room. A pipe
/// that already holds a block grows as a `SecureVec` does. Were the exact block refused, the append makes
/// its own (and fails as it always has).
fn fit(pipe: &mut SecureVec, len: usize) {
    if pipe.capacity() != 0 || len == 0 {
        return;
    }
    if let Some(block) = spare(len) {
        *pipe = SecureVec::over(block, len);
    } else if let Ok(block) = SecureVec::with_capacity(len) {
        *pipe = block;
    }
}

/// An emptied pipe gives its block back, wiped as it was read or written out: to the thread's spares, where
/// it may take the place of a smaller one, else to the allocator. The conn holds none either way.
fn release(pipe: &mut SecureVec) {
    if !pipe.is_empty() || pipe.capacity() == 0 {
        return;
    }
    let block = std::mem::take(pipe).into_vec();
    let _ = SPARE.try_with(|spares| {
        if let Ok(mut spares) = spares.try_borrow_mut() {
            if block.capacity() > SPARE_BLOCK {
                return;
            }
            if spares.len() < SPARES {
                spares.push(block);
            } else if let Some(least) = spares.iter_mut().min_by_key(|b| b.capacity())
                && least.capacity() < block.capacity()
            {
                *least = block;
            }
        }
    });
}

#[derive(Default)]
struct Pipes {
    /// The far end's bytes not yet read: wiped as they are read and when the conn is released.
    read: SecureVec,
    eof: bool,
    reader: Option<Waker>,
    write: SecureVec,
    writer: Option<Waker>,
    /// The labels of the bytes in `write` and of the bytes the serializer encoded and has not written yet.
    labels: Queue,
    /// A label sink was handed out: from then on every written byte must be under a label.
    labelled: bool,
    /// The serializer wrote a byte no label covers. The conn is failed: nothing more leaves it.
    fault: bool,
    shut: bool,
}

#[derive(Default)]
struct Sched {
    /// Task ids whose waker fired (each at most once: the `queued` flag dedupes).
    ready: VecDeque<usize>,
    /// Futures spawned (by `MemIo::spawn` or `MemExec`) and not yet in the slab.
    inbox: Vec<Task>,
}

/// One live sleep: its deadline on the clock `run` is given, whether it fired, the task waiting on it.
struct Slot {
    id: u64,
    deadline_ns: u64,
    fired: bool,
    waker: Option<Waker>,
}

/// The conn's live sleeps, in no order. Each `MemSleep` names its slot by `id` and removes it when
/// dropped, so `live` holds only sleeps someone still awaits. Its buffer is kept by `Shared`, grows
/// to the most sleeps live at once (hyper keeps a few per conn) and is released with the conn.
#[derive(Default)]
struct Timers {
    next: u64,
    live: Vec<Slot>,
}
impl Timers {
    fn slot(&mut self, id: u64) -> Option<&mut Slot> {
        self.live.iter_mut().find(|s| s.id == id)
    }
}

struct Shared {
    pipes: Mutex<Pipes>,
    sched: Mutex<Sched>,
    timers: Mutex<Timers>,
    now_ns: AtomicU64,
    /// The `Instant` that stands for zero on the clock `run` is given: `MemTimer::now` answers
    /// `base + now_ns`, and a deadline `Instant` (hyper's timer API) is read back as its distance
    /// from `base`. Only an anchor: no time is ever read from it.
    base: Instant,
}

/// A task's waker. `Shared` stores wakers (the pipe's reader and writer, timer slots), so the waker must not own `Shared`: a strong reference here would make the state
/// hold itself and never be freed. Once the conn is gone a wake has nothing to queue and does nothing.
struct TaskWaker {
    id: usize,
    queued: AtomicBool,
    shared: Weak<Shared>,
}
impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel)
            && let Some(shared) = self.shared.upgrade()
        {
            lock(&shared.sched).ready.push_back(self.id);
        }
    }
}

struct Entry {
    fut: Task,
    waker: Arc<TaskWaker>,
}

/// One connection's in-plugin executor and byte pipes for hyper/h2. Lives in the plugin's session state.
pub struct MemIo {
    shared: Arc<Shared>,
    tasks: Vec<Option<Entry>>,
    free: Vec<usize>,
    live: usize,
    budget_out: bool,
    /// An end mark the image decided and the answer had no room for: written first in the next `flush`.
    /// (The image's decision ends the stream in its own state, so it is never asked twice.)
    pending_end: Option<WireEnd>,
}

impl Default for MemIo {
    fn default() -> Self {
        Self::new()
    }
}

impl MemIo {
    pub fn new() -> Self {
        MemIo {
            shared: Arc::new(Shared {
                pipes: Mutex::new(Pipes::default()),
                sched: Mutex::new(Sched::default()),
                timers: Mutex::new(Timers::default()),
                now_ns: AtomicU64::new(0),
                base: Instant::now(),
            }),
            tasks: Vec::new(),
            free: Vec::new(),
            live: 0,
            budget_out: false,
            pending_end: None,
        }
    }
    /// The hyper IO object for this conn (implements hyper::rt::Read + hyper::rt::Write). Call once.
    pub fn io(&self) -> MemStream {
        MemStream {
            shared: self.shared.clone(),
        }
    }
    /// Implements hyper::rt::Executor<F> for F: Future<Output = ()> + Send + 'static.
    pub fn executor(&self) -> MemExec {
        MemExec {
            shared: self.shared.clone(),
        }
    }
    /// Implements hyper::rt::Timer; time is the `now_mono_ns` the caller gives `run` (the Host's `mono_ns`).
    pub fn timer(&self) -> MemTimer {
        MemTimer {
            shared: self.shared.clone(),
        }
    }
    /// Feed bytes from `ingest` (empty = EOF) and wake the registered reader.
    pub fn feed(&mut self, bytes: &[u8]) {
        let waker = {
            let mut p = lock(&self.shared.pipes);
            if bytes.is_empty() {
                p.eof = true;
            } else {
                fit(&mut p.read, bytes.len());
                p.read.extend_from_slice(bytes);
            }
            p.reader.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
    /// Spawn a task on this conn (the connection driver itself, stream handlers).
    pub fn spawn(&mut self, fut: impl Future<Output = ()> + Send + 'static) {
        lock(&self.shared.sched).inbox.push(Box::pin(fut));
    }
    /// Poll only woken tasks, at most `budget` polls (256 by default), with now = mono_ns.
    pub fn run(&mut self, now_mono_ns: u64, budget: u32) -> Ran {
        self.shared.now_ns.store(now_mono_ns, Ordering::Release);
        self.fire_timers(now_mono_ns);
        let mut polls = 0u32;
        loop {
            self.admit();
            if polls >= budget {
                break;
            }
            let Some(id) = lock(&self.shared.sched).ready.pop_front() else {
                break;
            };
            let Some(entry) = self.tasks.get_mut(id).and_then(Option::as_mut) else {
                continue;
            };
            // Cleared before the poll, so a wake during it queues the task again. A swap, not a store: a wake from
            // another thread that still found the flag set is read here, so this poll sees what that thread wrote.
            entry.waker.queued.swap(false, Ordering::AcqRel);
            let waker = Waker::from(entry.waker.clone());
            let mut cx = Context::from_waker(&waker);
            polls += 1;
            if entry.fut.as_mut().poll(&mut cx).is_ready() {
                self.tasks[id] = None;
                self.free.push(id);
                self.live -= 1;
            }
        }
        self.admit();
        self.budget_out = !lock(&self.shared.sched).ready.is_empty();
        if self.budget_out {
            return Ran::BudgetLeft;
        }
        let p = lock(&self.shared.pipes);
        if self.live == 0 && (p.eof || p.shut) {
            Ran::Closed
        } else {
            Ran::Idle
        }
    }
    /// The label sink for this conn's serializer. Infallible; nothing is reserved. From the first call every
    /// byte the serializer writes must be under a label it stated.
    pub fn labels(&self) -> MemLabels {
        lock(&self.shared.pipes).labelled = true;
        MemLabels {
            shared: Arc::downgrade(&self.shared),
        }
    }

    /// Drains written bytes with their labels into WIRE_PART, WIRE_SEALED and WIRE_END records, in the order
    /// the serializer encoded them. `shape` is the image's say on each (see [`Shape`]). A full answer keeps
    /// the exact suffix for the next call: nothing is consumed that was not written.
    ///
    /// A conn that never asked for a label sink (a serializer without labels) leaves as stream 0, control.
    pub fn flush<W: RecordPut>(&mut self, out: &mut W, shape: &mut impl Shape) -> Flushed {
        let mut p = lock(&self.shared.pipes);
        let before = p.write.len();
        let mut full = false;
        if p.fault {
            return Flushed {
                full: false,
                held: before,
                fault: true,
            };
        }
        if let Some(end) = self.pending_end.take()
            && end.put(out).is_err()
        {
            self.pending_end = Some(end);
            return Flushed {
                full: true,
                held: before,
                fault: false,
            };
        }
        if !p.labelled {
            while !p.write.is_empty() {
                let n = p.write.len().min(PART_MAX);
                let part = WirePart {
                    stream: 0,
                    class: WIRE_CONTROL,
                };
                if part.put(out, &p.write.as_slice()[..n]).is_err() {
                    full = true;
                    break;
                }
                p.write.consume(n);
            }
        } else {
            while let Some(label) = p.labels.front() {
                match label {
                    Label::Span { stream, class, len } => {
                        let have = u64::try_from(p.write.len()).unwrap_or(u64::MAX).min(len);
                        let n = usize::try_from(have).unwrap_or(PART_MAX).min(PART_MAX);
                        if n == 0 {
                            // Encoded, not yet written by the serializer's own buffer: next call.
                            break;
                        }
                        let (as_stream, as_class) = shape.label(stream, class);
                        let part = WirePart {
                            stream: as_stream,
                            class: as_class,
                        };
                        if part.put(out, &p.write.as_slice()[..n]).is_err() {
                            full = true;
                            break;
                        }
                        shape.wrote(stream, class, n);
                        p.write.consume(n);
                        p.labels.took(n as u64);
                    }
                    Label::Sealed {
                        stream,
                        slot,
                        offset,
                        len,
                    } => {
                        if let Some(stream) = shape.sealed(stream, slot, offset, len) {
                            let sealed = WireSealed {
                                stream,
                                slot,
                                offset,
                                len,
                            };
                            if sealed.put(out).is_err() {
                                full = true;
                                break;
                            }
                        }
                        p.labels.pop();
                    }
                    Label::End { stream, how } => {
                        // The image decides the end once; a mark the answer has no room for is kept.
                        p.labels.pop();
                        if let Some((stream, how, arg)) = shape.end(stream, how) {
                            let end = WireEnd { stream, how, arg };
                            if end.put(out).is_err() {
                                self.pending_end = Some(end);
                                full = true;
                                break;
                            }
                        }
                    }
                }
            }
            // A byte in the pipe that no label covers: the serializer wrote what it never stated.
            if p.labels.is_empty() && !p.write.is_empty() {
                p.fault = true;
            }
            p.labels.release_if_empty();
        }
        // Everything written has left: the pipe's block goes (all zero, wiped as it was taken), so a
        // conn whose answer is out holds none.
        release(&mut p.write);
        if p.write.len() < before
            && let Some(waker) = p.writer.take()
        {
            waker.wake();
        }
        Flushed {
            full,
            held: p.write.len(),
            fault: p.fault,
        }
    }

    /// When the conn next needs a `timer` call: now when `run`'s budget ran out, else its earliest sleep.
    pub fn next_wake(&self) -> Option<u64> {
        if self.budget_out {
            Some(self.shared.now_ns.load(Ordering::Acquire))
        } else {
            self.earliest()
        }
    }

    /// Bytes this conn holds for the pipe in either direction (the idle and drop figures of the cost table).
    pub fn held(&self) -> usize {
        let p = lock(&self.shared.pipes);
        p.read.len() + p.write.len()
    }

    /// Nothing is under way on this conn as far as its executor can tell: `run`'s budget did not run out, no
    /// task is woken and waiting, none was spawned and not yet run, no byte waits in either pipe, and no
    /// label or end mark waits to leave. What a protocol library keeps inside its own task (a head it has
    /// read part of) is not visible here: the image judges that.
    pub fn is_settled(&self) -> bool {
        if self.budget_out || self.pending_end.is_some() {
            return false;
        }
        {
            let s = lock(&self.shared.sched);
            if !s.ready.is_empty() || !s.inbox.is_empty() {
                return false;
            }
        }
        let p = lock(&self.shared.pipes);
        p.read.is_empty() && p.write.is_empty() && p.labels.is_empty() && !p.fault
    }

    /// Drops every task spawned on this conn (the connection driver and whatever it spawned) with the sleeps
    /// they held and the wakers they left in the pipes, and gives back the storage the task slab, the run
    /// queue and the timer table grew to. The conn stays: its pipes, its clock and its label sink are kept,
    /// and a task spawned afterwards serves it. `spawn` hands out no handle, so this is how an image ends
    /// its protocol library's connection and keeps the conn (the idle notice, `E_IDLE`).
    ///
    /// The tasks are dropped outside every lock (a dropped task may wake or spawn), until dropping spawns
    /// no more; a wake a dropped task gave is forgotten with the run queue.
    pub fn retire_tasks(&mut self) {
        drop(std::mem::take(&mut self.tasks));
        loop {
            let spawned = std::mem::take(&mut lock(&self.shared.sched).inbox);
            if spawned.is_empty() {
                break;
            }
            drop(spawned);
        }
        self.free = Vec::new();
        self.live = 0;
        self.budget_out = false;
        let ready = std::mem::take(&mut lock(&self.shared.sched).ready);
        drop(ready);
        let wakers = {
            let mut p = lock(&self.shared.pipes);
            (p.reader.take(), p.writer.take())
        };
        drop(wakers);
        // Each sleep removed its own slot when its task went; only the table's storage is left.
        lock(&self.shared.timers).live.shrink_to_fit();
    }

    /// Moves spawned futures into the slab and queues each for its first poll.
    fn admit(&mut self) {
        let fresh = std::mem::take(&mut lock(&self.shared.sched).inbox);
        for fut in fresh {
            let id = self.free.pop().unwrap_or_else(|| {
                self.tasks.push(None);
                self.tasks.len() - 1
            });
            let waker = Arc::new(TaskWaker {
                id,
                queued: AtomicBool::new(true),
                shared: Arc::downgrade(&self.shared),
            });
            self.tasks[id] = Some(Entry { fut, waker });
            self.live += 1;
            lock(&self.shared.sched).ready.push_back(id);
        }
    }
    /// One walk of the live sleeps under one lock; the due ones' tasks are woken after it is released.
    fn fire_timers(&self, now: u64) {
        let mut wakers = Vec::new();
        for s in lock(&self.shared.timers).live.iter_mut() {
            if !s.fired && s.deadline_ns <= now {
                s.fired = true;
                wakers.extend(s.waker.take());
            }
        }
        for w in wakers {
            w.wake();
        }
    }
    fn earliest(&self) -> Option<u64> {
        lock(&self.shared.timers)
            .live
            .iter()
            .filter(|s| !s.fired)
            .map(|s| s.deadline_ns)
            .min()
    }
}

/// The conn's tasks end with it. One spawned after the last `run` still waits in `Shared`'s inbox
/// and may hold a handle to `Shared` (a `MemStream`, a `MemTimer`): `Shared` would hold itself, so
/// the inbox is emptied here, its tasks dropped outside the lock, until dropping spawns no more.
impl Drop for MemIo {
    fn drop(&mut self) {
        self.tasks.clear();
        loop {
            let spawned = std::mem::take(&mut lock(&self.shared.sched).inbox);
            if spawned.is_empty() {
                break;
            }
            drop(spawned);
        }
    }
}

/// The conn's byte pipe for hyper: reads what `feed` supplied, writes what `flush` drains.
pub struct MemStream {
    shared: Arc<Shared>,
}
impl hyper::rt::Read for MemStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut p = lock(&self.shared.pipes);
        if !p.read.is_empty() {
            // Straight from the pipe into hyper's cursor, then wiped from the pipe.
            let n = p.read.len().min(buf.remaining());
            buf.put_slice(&p.read.as_slice()[..n]);
            p.read.consume(n);
            // Read to the end: the pipe's block goes (all zero, wiped as it was read), so a conn
            // between requests holds none.
            release(&mut p.read);
            return Poll::Ready(Ok(()));
        }
        if p.eof {
            return Poll::Ready(Ok(()));
        }
        p.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}
impl hyper::rt::Write for MemStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut p = lock(&self.shared.pipes);
        if p.shut {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if p.fault {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        // Every byte is under a label stated before it was written (the serializer labels at encode).
        if p.labelled {
            let held = u64::try_from(p.write.len()).unwrap_or(u64::MAX);
            let room = p.labels.covered().saturating_sub(held);
            if u64::try_from(buf.len()).unwrap_or(u64::MAX) > room {
                p.fault = true;
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
        }
        let _ = cx;
        fit(&mut p.write, buf.len());
        p.write.extend_from_slice(buf);

        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        lock(&self.shared.pipes).shut = true;
        Poll::Ready(Ok(()))
    }
}

/// Hands hyper's spawned futures to the conn's task slab.
#[derive(Clone)]
pub struct MemExec {
    shared: Arc<Shared>,
}
impl<F> hyper::rt::Executor<F> for MemExec
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, fut: F) {
        lock(&self.shared.sched).inbox.push(Box::pin(fut));
    }
}

/// hyper's timer over the monotonic time `run` is given.
#[derive(Clone)]
pub struct MemTimer {
    shared: Arc<Shared>,
}
impl MemTimer {
    /// One allocation, the box hyper's trait asks for: the slot lives in the conn's `Timers`.
    fn sleep_at(&self, deadline_ns: u64) -> Pin<Box<dyn hyper::rt::Sleep>> {
        let id = {
            let mut timers = lock(&self.shared.timers);
            let id = timers.next;
            timers.next = id.wrapping_add(1);
            timers.live.push(Slot {
                id,
                deadline_ns,
                fired: false,
                waker: None,
            });
            id
        };
        Box::pin(MemSleep {
            shared: self.shared.clone(),
            id,
        })
    }
    /// A deadline `Instant` as nanoseconds on the clock `run` is given: its distance from `base`.
    fn offset(&self, at: Instant) -> u64 {
        u64::try_from(at.saturating_duration_since(self.shared.base).as_nanos()).unwrap_or(u64::MAX)
    }
    /// The `Instant` that names `ns` on the clock `run` is given: the inverse of `offset`. An
    /// `Instant` reaches far more than 2^64 nanoseconds (585 years) past any `base` on every std
    /// target, so the add does not fail; `base` only stands in for a time no `Instant` can name.
    fn instant_at(&self, ns: u64) -> Instant {
        self.shared
            .base
            .checked_add(Duration::from_nanos(ns))
            .unwrap_or(self.shared.base)
    }
}
impl hyper::rt::Timer for MemTimer {
    /// The time `run` was last given, never the OS clock: hyper states its deadlines as
    /// `now() + d`, so each one lands on the one clock `run` compares with and WAKE_AT names.
    fn now(&self) -> Instant {
        self.instant_at(self.shared.now_ns.load(Ordering::Acquire))
    }
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn hyper::rt::Sleep>> {
        let add = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.sleep_at(
            self.shared
                .now_ns
                .load(Ordering::Acquire)
                .saturating_add(add),
        )
    }
    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn hyper::rt::Sleep>> {
        self.sleep_at(self.offset(deadline))
    }
    fn reset(&self, sleep: &mut Pin<Box<dyn hyper::rt::Sleep>>, new_deadline: Instant) {
        let at = self.offset(new_deadline);
        if let Some(s) = sleep.as_mut().downcast_mut_pin::<MemSleep>() {
            if let Some(slot) = lock(&s.shared.timers).slot(s.id) {
                slot.deadline_ns = at;
                slot.fired = false;
            }
        } else {
            *sleep = self.sleep_at(at);
        }
    }
}

/// A sleep hyper holds: its slot in the conn's `Timers`, by id, for as long as it lives.
struct MemSleep {
    shared: Arc<Shared>,
    id: u64,
}
impl hyper::rt::Sleep for MemSleep {}

impl Future for MemSleep {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let now = self.shared.now_ns.load(Ordering::Acquire);
        let mut timers = lock(&self.shared.timers);
        // The slot is removed only when this sleep is dropped, so it is always there.
        let Some(s) = timers.slot(self.id) else {
            return Poll::Ready(());
        };
        if s.fired || s.deadline_ns <= now {
            s.fired = true;
            return Poll::Ready(());
        }
        match &mut s.waker {
            Some(w) if w.will_wake(cx.waker()) => {}
            w => *w = Some(cx.waker().clone()),
        }
        Poll::Pending
    }
}

impl Drop for MemSleep {
    fn drop(&mut self) {
        let gone = {
            let mut timers = lock(&self.shared.timers);
            let at = timers.live.iter().position(|s| s.id == self.id);
            at.map(|i| timers.live.swap_remove(i))
        };
        // The slot's waker is released after the lock, as it was when the slot was its own `Arc`.
        drop(gone);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ran {
    Idle,
    BudgetLeft,
    Closed,
}

/// What one `flush` left behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flushed {
    /// The answer had no room for the next record: call again (ask for a `timer` now).
    pub full: bool,
    /// Bytes still in the pipe.
    pub held: usize,
    /// The serializer wrote a byte it never labelled: the conn is failed.
    pub fault: bool,
}

/// The conn's label sink: what the serializer's observer writes into. Holds the conn weakly, so a sink kept
/// by a task or by the protocol library never keeps the conn's state alive; after the conn is gone a label
/// has nowhere to go and is dropped.
#[derive(Clone)]
pub struct MemLabels {
    shared: Weak<Shared>,
}

impl std::fmt::Debug for MemLabels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemLabels")
    }
}

impl MemLabels {
    /// `len` bytes were encoded for `stream` (0: the connection); `payload`: they are body bytes.
    pub fn span(&self, stream: u64, payload: bool, len: usize) {
        if let Some(shared) = self.shared.upgrade() {
            lock(&shared.pipes).labels.span(
                stream,
                payload,
                u64::try_from(len).unwrap_or(u64::MAX),
            );
        }
    }
    /// The engine writes bytes `offset..offset + len` of sealed value `slot` at this point of `stream`.
    pub fn sealed(&self, stream: u64, slot: u32, offset: u32, len: u32) {
        if let Some(shared) = self.shared.upgrade() {
            lock(&shared.pipes).labels.sealed(stream, slot, offset, len);
        }
    }
    /// Nothing more is encoded for `stream`.
    pub fn end(&self, stream: u64, how: Ended) {
        if let Some(shared) = self.shared.upgrade() {
            lock(&shared.pipes).labels.end(stream, how);
        }
    }
}

/// `fut`, unless `sleep` passes first (`None`): a deadline on one step of an image's exchange, over
/// [`MemTimer`]'s sleeps. `fut` is polled before `sleep`, so a result that is ready when the deadline
/// passes is kept. An image that must also stop on its own signal checks it around this race.
pub async fn within<T>(
    sleep: &mut Pin<Box<dyn hyper::rt::Sleep>>,
    fut: impl Future<Output = T>,
) -> Option<T> {
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(v) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
#[path = "exec_pool_tests.rs"]
mod pool_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memio::records::{Answer, Buf, Rec, WIRE_PAYLOAD};
    use hyper::rt::Write;
    use std::future::poll_fn;

    /// Lets every label through as stated and ends a stream as the serializer said.
    struct AsStated;
    impl Shape for AsStated {
        fn label(&self, stream: u64, class: u32) -> (u64, u32) {
            (stream, class)
        }
        fn wrote(&mut self, _: u64, _: u32, _: usize) {}
        fn sealed(&self, stream: u64, _: u32, _: u32, _: u32) -> Option<u64> {
            Some(stream)
        }
        fn end(&mut self, stream: u64, how: Ended) -> Option<(u64, u32, u32)> {
            Some(match how {
                Ended::Flush => (stream, crate::memio::records::END_FLUSH, 0),
                Ended::Shutdown => (stream, crate::memio::records::END_SHUTDOWN, 0),
                Ended::Failed(code) => (stream, crate::memio::records::END_FAILED, code),
            })
        }
    }

    fn write(m: &mut MemIo, bytes: &'static [u8]) {
        let mut io = m.io();
        m.spawn(async move {
            let n = poll_fn(|cx| Pin::new(&mut io).poll_write(cx, bytes)).await;
            assert_eq!(n.ok(), Some(bytes.len()));
        });
        m.run(0, 16);
    }

    #[test]
    fn bytes_leave_under_the_labels_stated_at_encode_in_order() {
        let mut m = MemIo::new();
        let labels = m.labels();
        labels.span(1, false, 4);
        labels.sealed(1, 0, 0, 9);
        labels.span(1, false, 2);
        labels.span(1, true, 3);
        labels.end(1, Ended::Flush);
        write(&mut m, b"HEAD\r\nabc");
        let mut out = Buf::default();
        let left = m.flush(&mut out, &mut AsStated);
        assert_eq!(
            left,
            Flushed {
                full: false,
                held: 0,
                fault: false
            }
        );
        let got: Vec<_> = Answer::new(&out.0).map(Result::unwrap).collect();
        assert_eq!(got.len(), 5);
        assert!(
            matches!(got[0], Rec::Part(p, b"HEAD") if p.stream == 1 && p.class == WIRE_CONTROL)
        );
        assert!(matches!(got[1], Rec::Sealed(s) if s.slot == 0 && s.len == 9));
        assert!(matches!(got[2], Rec::Part(p, b"\r\n") if p.class == WIRE_CONTROL));
        assert!(matches!(got[3], Rec::Part(p, b"abc") if p.class == WIRE_PAYLOAD));
        assert!(matches!(got[4], Rec::End(e) if e.stream == 1));
    }

    /// A pipe that holds no block takes one of exactly the bytes it is given: a small message has nothing
    /// zeroed or held past it, in either direction (SPEED-INGRESS).
    #[test]
    fn a_pipe_with_no_block_takes_one_the_size_of_its_message() {
        const REQUEST: &[u8] = b"GET /healthz HTTP/1.1\r\nhost: busbar.test\r\n\r\n";
        const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n";
        let mut m = MemIo::new();
        m.feed(REQUEST);
        assert_eq!(lock(&m.shared.pipes).read.capacity(), REQUEST.len());
        let labels = m.labels();
        labels.span(1, false, HEAD.len());
        write(&mut m, HEAD);
        assert_eq!(lock(&m.shared.pipes).write.capacity(), HEAD.len());
        // A second message while the first is still held grows the block as before.
        labels.span(1, true, 2);
        write(&mut m, b"ok");
        let p = lock(&m.shared.pipes);
        assert_eq!(p.write.as_slice(), [HEAD, &b"ok"[..]].concat().as_slice());
    }

    #[test]
    fn a_byte_no_label_covers_fails_the_conn_and_nothing_leaves() {
        let mut m = MemIo::new();
        let labels = m.labels();
        labels.span(0, false, 2);
        let mut io = m.io();
        m.spawn(async move {
            let wrote = poll_fn(|cx| Pin::new(&mut io).poll_write(cx, b"abc")).await;
            assert!(wrote.is_err());
        });
        m.run(0, 16);
        let mut out = Buf::default();
        assert!(m.flush(&mut out, &mut AsStated).fault);
        assert!(out.0.is_empty());
    }

    #[test]
    fn an_idle_conn_holds_nothing_for_labels_and_a_dropped_conn_frees_its_state() {
        let mut m = MemIo::new();
        let labels = m.labels();
        labels.span(0, false, 3);
        write(&mut m, b"abc");
        let mut out = Buf::default();
        let _ = m.flush(&mut out, &mut AsStated);
        assert_eq!(m.held(), 0);
        let state = Arc::downgrade(&m.shared);
        drop(m);
        // The sink outlives the conn and keeps nothing alive.
        labels.span(0, false, 1);
        assert_eq!(state.strong_count(), 0);
    }

    /// A writer with room for a stated number of records.
    struct Tight {
        buf: Buf,
        room: usize,
    }
    impl RecordPut for Tight {
        type Full = ();
        fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), ()> {
            if self.room == 0 {
                return Err(());
            }
            self.room -= 1;
            let Ok(()) = self.buf.put_parts(tag, parts);
            Ok(())
        }
    }

    /// An end mark the answer has no room for is written first in the next answer, once: the image is
    /// asked about a stream's end exactly once.
    #[test]
    fn an_end_mark_that_did_not_fit_leaves_first_in_the_next_answer_and_only_once() {
        let mut m = MemIo::new();
        let labels = m.labels();
        labels.span(1, true, 3);
        labels.end(1, Ended::Flush);
        labels.span(0, false, 1);
        write(&mut m, b"abc!");
        let mut first = Tight {
            buf: Buf::default(),
            room: 1,
        };
        let left = m.flush(&mut first, &mut AsStated);
        assert!(left.full && left.held == 1);
        let mut second = Tight {
            buf: Buf::default(),
            room: 8,
        };
        let left = m.flush(&mut second, &mut AsStated);
        assert!(!left.full && left.held == 0);
        let got: Vec<_> = Answer::new(&second.buf.0).map(Result::unwrap).collect();
        assert_eq!(got.len(), 2);
        assert!(matches!(got[0], Rec::End(e) if e.stream == 1));
        assert!(matches!(got[1], Rec::Part(p, b"!") if p.stream == 0));
    }

    /// The executor's clock is the caller's: a sleep asks for a wake at its deadline and fires there.
    #[test]
    fn a_sleep_asks_for_its_wake_and_fires_at_the_time_run_is_given() {
        use hyper::rt::Timer as _;
        let mut m = MemIo::new();
        let timer = m.timer();
        let fired = Arc::new(AtomicBool::new(false));
        let seen = fired.clone();
        m.spawn(async move {
            timer.sleep(Duration::from_nanos(500)).await;
            seen.store(true, Ordering::Release);
        });
        assert_eq!(m.run(1_000, 16), Ran::Idle);
        assert_eq!(m.next_wake(), Some(1_500));
        m.run(1_499, 16);
        assert!(!fired.load(Ordering::Acquire));
        m.run(1_500, 16);
        assert!(fired.load(Ordering::Acquire));
        assert_eq!(m.next_wake(), None);
    }

    /// Retired tasks leave the conn and the conn stays: what they held is freed, the sleep they awaited asks
    /// for no wake, the read they left pending is not woken, and a task spawned afterwards reads the bytes
    /// fed next.
    #[test]
    fn retired_tasks_go_with_their_sleeps_and_a_new_task_serves_the_conn() {
        use hyper::rt::{Read as _, Timer as _};
        let mut m = MemIo::new();
        let timer = m.timer();
        let mut io = m.io();
        let held = Arc::new(());
        let witness = Arc::downgrade(&held);
        m.spawn(async move {
            let _held = held;
            let mut bytes = [0u8; 4];
            let mut buf = hyper::rt::ReadBuf::new(&mut bytes);
            let _ = poll_fn(|cx| Pin::new(&mut io).poll_read(cx, buf.unfilled())).await;
            timer.sleep(Duration::from_secs(30)).await;
        });
        let timer = m.timer();
        m.spawn(async move {
            timer.sleep(Duration::from_nanos(500)).await;
        });
        assert_eq!(m.run(1, 16), Ran::Idle);
        assert_eq!(m.next_wake(), Some(501));
        assert!(m.is_settled());
        m.retire_tasks();
        assert_eq!(witness.strong_count(), 0, "a task outlived retire_tasks");
        assert_eq!(m.next_wake(), None, "a sleep outlived its task");
        assert_eq!(m.run(600, 16), Ran::Idle);
        // The conn serves on.
        m.feed(b"abc");
        let got = Arc::new(Mutex::new(Vec::new()));
        let into = got.clone();
        let mut io = m.io();
        m.spawn(async move {
            let mut bytes = [0u8; 8];
            let mut buf = hyper::rt::ReadBuf::new(&mut bytes);
            let read = poll_fn(|cx| Pin::new(&mut io).poll_read(cx, buf.unfilled())).await;
            assert!(read.is_ok());
            lock(&into).extend_from_slice(buf.filled());
        });
        m.run(700, 16);
        assert_eq!(*lock(&got), b"abc");
        assert_eq!(m.held(), 0);
    }

    /// A conn with a woken task, or with bytes in a pipe, is not settled.
    #[test]
    fn a_conn_with_work_waiting_is_not_settled() {
        let mut m = MemIo::new();
        assert!(m.is_settled());
        m.feed(b"x");
        assert!(!m.is_settled(), "a byte waits to be read");
        let mut m = MemIo::new();
        m.spawn(async {});
        assert!(!m.is_settled(), "a task waits for its first poll");
        m.run(1, 16);
        assert!(m.is_settled());
    }

    /// A label sink for hyper over the conn's labels: HTTP/1 messages are named 1, 2, 3 in order.
    #[derive(Debug)]
    struct Named(MemLabels, AtomicU64);
    impl hyper::serialization::Labels for Named {
        fn message(&self) -> u64 {
            self.1.fetch_add(1, Ordering::AcqRel) + 1
        }
        fn span(&self, stream: u64, payload: bool, len: usize) {
            self.0.span(stream, payload, len);
        }
        fn sealed(&self, stream: u64, slot: u32, offset: u32, len: u32) {
            self.0.sealed(stream, slot, offset, len);
        }
        fn end(&self, stream: u64, how: hyper::serialization::End) {
            self.0.end(
                stream,
                match how {
                    hyper::serialization::End::Flush => Ended::Flush,
                    hyper::serialization::End::Shutdown => Ended::Shutdown,
                    hyper::serialization::End::Failed(code) => Ended::Failed(code),
                },
            );
        }
    }

    /// THE FORK AND THE HELPER MEET HERE, with no image and no engine: hyper's HTTP/1.1 server states a
    /// label for every byte it writes, in order, and the bytes leave as the parts of the answer: the head
    /// as control, the body as payload, then the message's end. Two requests on one conn are two streams.
    #[test]
    fn hyper_labels_every_byte_of_two_http1_answers_on_one_conn() {
        let mut m = MemIo::new();
        let sink = Arc::new(Named(m.labels(), AtomicU64::new(0)));
        let (io, timer) = (m.io(), m.timer());
        m.spawn(async move {
            let mut b = hyper::server::conn::http1::Builder::new();
            b.labels(sink).timer(timer);
            let svc =
                hyper::service::service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(String::from("ok")))
                });
            let _ = b.serve_connection(io, svc).await;
        });
        m.run(0, 64);
        let mut host = Buf::default();
        for now in [1, 2] {
            m.feed(b"GET /healthz HTTP/1.1\r\nhost: busbar.test\r\n\r\n");
            m.run(now, 64);
            let left = m.flush(&mut host, &mut AsStated);
            assert!(!left.fault && !left.full && left.held == 0);
        }
        let got: Vec<_> = Answer::new(&host.0).map(Result::unwrap).collect();
        for stream in [1u64, 2] {
            let mut wire = Vec::new();
            let mut payload = Vec::new();
            for rec in &got {
                if let Rec::Part(p, bytes) = rec
                    && p.stream == stream
                {
                    wire.extend_from_slice(bytes);
                    if p.class == WIRE_PAYLOAD {
                        payload.extend_from_slice(bytes);
                    }
                }
            }
            assert!(wire.starts_with(b"HTTP/1.1 200 OK\r\n"), "stream {stream}");
            assert!(wire.ends_with(b"\r\n\r\nok"), "stream {stream}");
            assert_eq!(payload, b"ok", "stream {stream}");
            let ends = got
                .iter()
                .filter(|rec| {
                    matches!(rec, Rec::End(e) if e.stream == stream && e.how == crate::memio::records::END_FLUSH)
                })
                .count();
            assert_eq!(ends, 1, "stream {stream}");
        }
        // Nothing was written that is not one of the two answers.
        assert!(
            got.iter()
                .all(|rec| !matches!(rec, Rec::Part(p, _) if p.stream == 0))
        );
    }
}
