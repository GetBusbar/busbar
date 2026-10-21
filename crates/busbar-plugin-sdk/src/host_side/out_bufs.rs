// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-owned zero-initialized output buffers and per-thread/global free queues.
//!
//! Every `OutBuf` is allocated zeroed (`vec![0u8; cap]`, never `with_capacity`/`reserve`/`set_len`/`MaybeUninit`)
//! and wipes `[0, min(high_water, own_cap))` on reset, growth, and drop so credentials never leak across calls.

use core::cell::RefCell;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;

use crate::ffi::host::OutLease;
use crossbeam_queue::ArrayQueue;

use crate::records::{Full, RawWrite, Writer};

pub(crate) use crate::ffi::host::CLASSES;

fn class_of(cap: usize) -> Option<usize> {
    CLASSES.iter().position(|&size| size == cap)
}

fn wipe(bytes: &mut [u8]) {
    crate::secure::wipe(bytes);
}

/// Host-owned zero-initialized output buffer tracking host capacity and written high-water mark.
///
/// Growth allocates or pops a larger zeroed class block, copies written bytes, and wipes/releases the old block
/// (never reallocates in place). Every plugin-reported length is clamped to host-owned `buf.len()`.
pub struct OutBuf {
    buf: Vec<u8>,
    len: usize,
    high_water: usize,
    max_out: usize,
    secret: bool,
}

impl OutBuf {
    fn zeroed(cap: usize, max_out: usize) -> OutBuf {
        OutBuf {
            buf: vec![0u8; cap],
            len: 0,
            high_water: 0,
            max_out,
            secret: false,
        }
    }

    fn cap(&self) -> usize {
        self.buf.len()
    }

    fn raise(&mut self, v: usize) {
        let cap = self.cap();
        self.high_water = self.high_water.max(v.min(cap)).min(cap);
    }

    fn clear(&mut self) {
        let end = self.len.max(self.high_water).min(self.cap());
        if let Some(touched) = self.buf.get_mut(..end) {
            wipe(touched);
        }
        self.len = 0;
        self.high_water = 0;
        self.secret = false;
    }
}

/// Pooled [`OutBuf`] handle. Drop wipes `[0, high_water)` and returns the block to its current size class.
#[derive(Default)]
pub struct HostOut {
    buf: Option<OutBuf>,
    queues: Option<&'static BufQueues>,
}
impl HostOut {
    pub(crate) const fn empty() -> HostOut {
        HostOut {
            buf: None,
            queues: None,
        }
    }

    pub fn bytes(&self) -> &[u8] {
        match &self.buf {
            Some(held) => held.buf.get(..held.len.min(held.cap())).unwrap_or(&[]),
            None => &[],
        }
    }
    pub fn reset(&mut self) {
        if let Some(held) = &mut self.buf {
            held.clear();
        }
    }
    // Extract the backing block for an async chain, wiping any exposed bytes past `len`.
    pub(crate) fn take_block(&mut self) -> Option<(Vec<u8>, usize)> {
        let mut held = self.buf.take()?;
        let len = held.len.min(held.cap());
        let end = held.high_water.min(held.cap()).max(len);
        if let Some(tail) = held.buf.get_mut(len..end) {
            wipe(tail);
        }
        Some((core::mem::take(&mut held.buf), len))
    }
    /// Append raw bytes without a record header; leaves buffer unchanged on `Full`.
    pub fn put_bytes(&mut self, bytes: &[u8]) -> Result<(), Full> {
        self.room(bytes.len())?;
        self.append_secret(bytes);
        Ok(())
    }
    pub fn is_held(&self) -> bool {
        self.buf.is_some()
    }
    pub fn capacity(&self) -> usize {
        self.buf.as_ref().map_or(0, OutBuf::cap)
    }
    /// Full backing slice `[0, capacity)` for zeroing verification only (use [`Self::bytes`] for answers).
    pub fn whole(&self) -> &[u8] {
        self.buf
            .as_ref()
            .map_or(&[][..], |held| held.buf.as_slice())
    }

    pub(crate) fn set_max_out(&mut self, max_out: usize) {
        if let Some(held) = &mut self.buf {
            held.max_out = max_out;
        }
    }

    // Lend the clean zeroed block via `OutLease::clean` for one plugin call, clamping the returned length to host cap.
    // None: too many entries are nested on this thread; the block stays held here.
    pub(crate) fn lend<R>(&mut self, call: impl FnOnce(&mut OutLease) -> R) -> Option<R> {
        let mut held = self.buf.take()?;
        if held.len != 0 || held.high_water != 0 {
            held.clear();
        }
        let block = core::mem::take(&mut held.buf);
        let mut lease = match OutLease::clean(block, held.max_out) {
            Ok(lease) => lease,
            Err(block) => {
                held.buf = block;
                self.buf = Some(held);
                return None;
            }
        };
        let answer = call(&mut lease);
        let (block, len) = lease.into_buf();
        held.buf = block;
        held.len = len.min(held.cap());
        held.high_water = 0;
        held.secret = held.len > 0;
        held.raise(len);
        self.buf = Some(held);
        Some(answer)
    }

    fn queues(&self) -> &'static BufQueues {
        self.queues.unwrap_or_else(BufQueues::global)
    }

    // Expose up to `n` writable bytes within `max_out`, advancing `high_water` so uncommitted writes are still wiped.
    pub(crate) fn spare(&mut self, n: usize) -> Option<&mut [u8]> {
        let n = match self.room(n) {
            Ok(()) => n,
            Err(Full) => self.buf.as_ref().map_or(0, |held| {
                held.cap().min(held.max_out).saturating_sub(held.len)
            }),
        };
        let held = self.buf.as_mut()?;
        let end = held.len.checked_add(n)?;
        // Whatever is read into it: a later growth moves it as a secret.
        held.secret = true;
        held.raise(end);
        held.buf.get_mut(held.len..end)
    }
    pub(crate) fn commit(&mut self, n: usize) {
        if let Some(held) = self.buf.as_mut() {
            held.len = (held.len + n).min(held.high_water);
        }
    }
}

impl HostOut {
    fn append_with(&mut self, bytes: &[u8], secret: bool) {
        let Some(held) = self.buf.as_mut() else {
            assert!(bytes.is_empty(), "a write into an empty HostOut");
            return;
        };
        let end = held.len + bytes.len();
        let Some(dst) = held.buf.get_mut(held.len..end) else {
            panic!("a record write past the room it made");
        };
        if secret {
            held.secret = true;
            crate::secure::copy_bytes(dst, bytes);
        } else {
            dst.copy_from_slice(bytes);
        }
        held.len = end;
        held.raise(end);
    }
}

impl RawWrite for HostOut {
    fn written(&self) -> usize {
        self.buf.as_ref().map_or(0, |held| held.len)
    }
    // Grow via a fresh zeroed class block (never `reserve`/`realloc`) and wipe/release the old block.
    fn room(&mut self, need: usize) -> Result<(), Full> {
        let queues = self.queues();
        let held = self.buf.as_mut().ok_or(Full)?;
        let want = held.len.checked_add(need).ok_or(Full)?;
        if want > held.max_out {
            return Err(Full);
        }
        if want <= held.cap() {
            return Ok(());
        }
        let mut grown = queues.take(want, held.max_out);
        if let (Some(dst), Some(src)) = (grown.buf.get_mut(..held.len), held.buf.get(..held.len)) {
            if held.secret {
                crate::secure::copy_bytes(dst, src);
            } else {
                dst.copy_from_slice(src);
            }
        }
        grown.len = held.len;
        grown.secret = held.secret;
        grown.raise(held.len);
        let old = core::mem::replace(held, grown);
        queues.release(old);
        Ok(())
    }
    fn append(&mut self, bytes: &[u8]) {
        self.append_with(bytes, false);
    }
    fn append_secret(&mut self, bytes: &[u8]) {
        self.append_with(bytes, true);
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        if let Some(held) = self.buf.as_mut() {
            let end = at + bytes.len();
            assert!(end <= held.len, "a patch past the written bytes");
            if let Some(dst) = held.buf.get_mut(at..end) {
                dst.copy_from_slice(bytes);
            }
        }
    }
    fn truncate(&mut self, len: usize) {
        if let Some(held) = self.buf.as_mut() {
            if let Some(tail) = held.buf.get_mut(len..held.len) {
                wipe(tail);
            }
            held.len = held.len.min(len);
        }
    }
}

impl Writer for HostOut {
    crate::records::raw_writer_methods!(self => self);
}

impl Drop for HostOut {
    fn drop(&mut self) {
        if let Some(held) = self.buf.take() {
            self.queues().release(held);
        }
    }
}

/// Global byte cap across all shared free queues (256 KiB; 1 MiB and 16 MiB blocks are not retained).
pub const SHARED_RETENTION_CAP: usize = 256 << 10;

/// Sizing parameters for [`BufQueues`].
#[derive(Clone, Copy, Debug)]
pub struct BufQueueCaps {
    pub inflight: u32,
}
impl Default for BufQueueCaps {
    fn default() -> Self {
        BufQueueCaps { inflight: 1024 }
    }
}

/// Process-wide bounded MPMC free queues (4 KiB, 64 KiB, 1 MiB) fronted by per-thread magazines.
/// All retained blocks are zeroed before release and capped by [`SHARED_RETENTION_CAP`], which a
/// 1 MiB block alone is over: its queue stays empty and the block is freed.
pub struct BufQueues {
    queues: [ArrayQueue<OutBuf>; 3],
    retained_bytes: AtomicUsize,
    max_retained_bytes: usize,
    misses: AtomicU64,
    drops: AtomicU64,
}

static GLOBAL: OnceLock<BufQueues> = OnceLock::new();

fn grow_take(size: usize) -> Option<Vec<u8>> {
    class_of(size)?;
    let mut buf = BufQueues::global().take(size, 0);
    Some(core::mem::take(&mut buf.buf))
}

fn grow_give(block: Vec<u8>) {
    BufQueues::global().release(OutBuf {
        buf: block,
        len: 0,
        high_water: 0,
        max_out: 0,
        secret: false,
    });
}

/// Buffer lifecycle event delivered to the process-wide conformance observer ([`observe_bufs`]).
#[derive(Clone, Copy, Debug)]
pub enum BufEvent<'a> {
    Taken { block: usize },
    Released { block: usize, bytes: &'a [u8] },
}

static OBSERVER: OnceLock<for<'a> fn(BufEvent<'a>)> = OnceLock::new();

/// Install a one-shot process-wide buffer observer (conformance probe only).
pub fn observe_bufs(observer: for<'a> fn(BufEvent<'a>)) {
    let _ = OBSERVER.set(observer);
}

impl BufQueues {
    /// Queues sized by `caps` (tests build their own and leak it; production has the one global).
    pub(crate) fn new(caps: BufQueueCaps) -> BufQueues {
        let inflight = usize::try_from(caps.inflight).unwrap_or(usize::MAX).max(1);
        BufQueues {
            queues: [
                ArrayQueue::new(inflight.saturating_mul(4).min(128)),
                ArrayQueue::new((inflight / 4).clamp(1, 16)),
                ArrayQueue::new(1),
            ],
            retained_bytes: AtomicUsize::new(0),
            max_retained_bytes: SHARED_RETENTION_CAP,
            misses: AtomicU64::new(0),
            drops: AtomicU64::new(0),
        }
    }
    /// Frees every block this thread caches: its magazines and its sync buffers. The shared queues, which
    /// every worker draws from, are left alone ([`BufQueues::flush_shared`]).
    pub fn flush_local() {
        let _ = Local::with(|local| {
            local.mags = [const { Mag::EMPTY }; 4];
            local.ops = 0;
        });
        let _ = SYNC.try_with(|cell| {
            if let Ok(mut sync) = cell.try_borrow_mut() {
                if let Some(mut held) = sync.args.buf.take() {
                    held.clear();
                }
                if let Some(mut held) = sync.out.buf.take() {
                    held.clear();
                }
            }
        });
    }
    /// Frees every idle block of the process-wide shared queues: at boot teardown, and by a worker that has sat idle
    /// while the others serve, which then allocate afresh.
    pub fn flush_shared() {
        if let Some(global) = GLOBAL.get() {
            for class in 0..global.queues.len() {
                while global.pop_shared(class).is_some() {}
            }
        }
    }
    /// Total bytes currently retained in the shared free queues (bounded by [`SHARED_RETENTION_CAP`]).
    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes.load(Ordering::Relaxed)
    }
    pub fn global() -> &'static BufQueues {
        GLOBAL.get_or_init(|| {
            // Wire `busbar-ffi`'s `grow` to recycle blocks through this slab (installed once).
            crate::ffi::host::recycle_blocks(crate::ffi::host::BlockRecycler {
                take: grow_take,
                give: grow_give,
            });
            BufQueues::new(BufQueueCaps::default())
        })
    }
    pub fn acquire(&'static self, max_out: usize) -> HostOut {
        HostOut {
            buf: Some(self.take(CLASSES[0], max_out)),
            queues: Some(self),
        }
    }
    /// Acquires a buffer sized up front for at least `initial` bytes (clamped to `[CLASSES[0], max_out]`).
    /// Requests above `CLASSES[1]` (64 KiB) are sized in 16 KiB steps instead of jumping straight to
    /// the unretained 1 MiB class (`CLASSES[2]`).
    pub fn acquire_sized(&'static self, initial: usize, max_out: usize) -> HostOut {
        let want = initial.clamp(CLASSES[0], max_out.max(CLASSES[0]));
        let buf = if want <= CLASSES[1] {
            self.take(want, max_out)
        } else {
            let cap = want
                .checked_next_multiple_of(16 << 10)
                .unwrap_or(want)
                .min(max_out.max(want.checked_next_multiple_of(8).unwrap_or(want)));
            self.misses.fetch_add(1, Ordering::Relaxed);
            let buf = OutBuf::zeroed(cap, max_out);
            if let Some(observer) = OBSERVER.get() {
                observer(BufEvent::Taken {
                    block: buf.buf.as_ptr().addr(),
                });
            }
            buf
        };
        HostOut {
            buf: Some(buf),
            queues: Some(self),
        }
    }
    /// A buffer holding `bytes` verbatim (an `open` request: the bound config is not a record frame), growing up
    /// to `max_out`. Full when `bytes` does not fit.
    pub fn acquire_with(
        &'static self,
        max_out: usize,
        bytes: &[u8],
    ) -> Result<HostOut, crate::records::Full> {
        let mut out = self.acquire(max_out);
        out.room(bytes.len())?;
        out.append(bytes);
        Ok(out)
    }
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
    /// Buffers freed because their class queue was full, because keeping them would pass
    /// [`SHARED_RETENTION_CAP`] (any 1 MiB block does), or because no queue takes their size (16 MiB
    /// and above, or a block that [`Self::acquire_sized`] past 64 KiB or busbar-ffi's `grow` sized).
    pub fn drops(&self) -> u64 {
        self.drops.load(Ordering::Relaxed)
    }

    /// A block of the smallest class that fits `want` (one pop; a miss allocates it zeroed), or an exact zeroed
    /// block above 16 MiB (never queued). Every block comes back with `len = high_water = 0`.
    fn take(&self, want: usize, max_out: usize) -> OutBuf {
        let buf = match CLASSES.iter().position(|&size| size >= want) {
            None => OutBuf::zeroed(want.next_multiple_of(8), max_out),
            Some(class) => match self.pop(class) {
                Some(mut buf) => {
                    buf.max_out = max_out;
                    buf
                }
                None => {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    OutBuf::zeroed(CLASSES[class], max_out)
                }
            },
        };
        if let Some(observer) = OBSERVER.get() {
            observer(BufEvent::Taken {
                block: buf.buf.as_ptr().addr(),
            });
        }
        buf
    }

    /// Zeroes what the block exposed, then one push to its current class; a full queue, or a block of no class,
    /// frees it.
    fn release(&self, mut buf: OutBuf) {
        buf.clear();
        if let Some(observer) = OBSERVER.get() {
            observer(BufEvent::Released {
                block: buf.buf.as_ptr().addr(),
                bytes: &buf.buf,
            });
        }
        self.push(buf);
    }

    /// Whether these are the process's global queues (the only ones the threads' magazines front).
    fn is_global(&self) -> bool {
        GLOBAL
            .get()
            .is_some_and(|global| core::ptr::eq(global, self))
    }

    /// A block of `class`: from this thread's magazine when these are the global queues (refilled from the
    /// shared queue a batch at a time when it is empty), else one pop from the shared queue. None: a miss.
    fn pop(&self, class: usize) -> Option<OutBuf> {
        if self.is_global()
            && let Some(got) = Local::with(|local| local.take(self, class))
        {
            return got;
        }
        self.pop_shared(class)
    }

    /// An all-zero block back: to this thread's magazine when these are the global queues (a full one spills a
    /// batch to the shared queue first), else one push to the shared queue of its class. A full queue, or a block
    /// of no class, frees it.
    fn push(&self, buf: OutBuf) {
        let mut buf = Some(buf);
        if let Some(class) = buf.as_ref().and_then(|held| class_of(held.cap()))
            && self.is_global()
        {
            // Unreachable magazines (borrowed, or the thread exiting) leave the block in `buf`.
            let _ = Local::with(|local| local.give(self, class, &mut buf));
        }
        if let Some(buf) = buf {
            self.push_shared(buf);
        }
    }

    /// One pop from the shared queue of `class`: at most one CAS on a line every core shares. BUFQ-REST: this and
    /// [`BufQueues::push_shared`] are the only places a buffer-queue CAS happens (the work-counter tally site).
    fn pop_shared(&self, class: usize) -> Option<OutBuf> {
        #[cfg(test)]
        tests::count_shared(true);
        let buf = self.queues.get(class).and_then(ArrayQueue::pop)?;
        self.retained_bytes.fetch_sub(buf.cap(), Ordering::Relaxed);
        Some(buf)
    }

    /// One push to the shared queue of the block's class (a CAS on a line every core shares); a full queue,
    /// exceeding [`SHARED_RETENTION_CAP`], or a block size no queue takes (see [`Self::drops`]) frees it.
    fn push_shared(&self, buf: OutBuf) {
        let cap = buf.cap();
        let pushed = match class_of(cap).and_then(|class| self.queues.get(class)) {
            Some(queue)
                if self
                    .retained_bytes
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        cur.checked_add(cap)
                            .filter(|&next| next <= self.max_retained_bytes)
                    })
                    .is_ok() =>
            {
                #[cfg(test)]
                tests::count_shared(false);
                if queue.push(buf).is_ok() {
                    true
                } else {
                    self.retained_bytes.fetch_sub(cap, Ordering::Relaxed);
                    false
                }
            }
            _ => false,
        };
        if !pushed {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// Per-thread magazine capacities (classes 0..=1; a block of class 2 or 3 is kept nowhere and freed, bounding
// idle RSS) and refill/spill batch sizes.
const LOCAL_CAP: [usize; 4] = [8, 1, 0, 0];
const BATCH: [usize; 4] = [2, 1, 0, 0];
const MAG: usize = 8;
const TRIM_EVERY: u32 = 1024;

struct Mag {
    blocks: [Option<OutBuf>; MAG],
    len: usize,
    low: usize,
}

impl Mag {
    const EMPTY: Mag = Mag {
        blocks: [const { None }; MAG],
        len: 0,
        low: 0,
    };

    fn pop(&mut self) -> Option<OutBuf> {
        let at = self.len.checked_sub(1)?;
        let buf = self.blocks.get_mut(at)?.take()?;
        self.len = at;
        self.low = self.low.min(at);
        Some(buf)
    }

    fn push(&mut self, buf: OutBuf, cap: usize) -> Option<OutBuf> {
        if self.len >= cap {
            return Some(buf);
        }
        match self.blocks.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(buf);
                self.len += 1;
                None
            }
            None => Some(buf),
        }
    }
}

// Per-thread cache of zeroed blocks avoiding shared-queue CAS on steady-state same-thread calls; trims unused blocks periodically.
struct Local {
    mags: [Mag; 4],
    ops: u32,
}

std::thread_local! {
    static LOCAL: RefCell<Local> = const {
        RefCell::new(Local { mags: [const { Mag::EMPTY }; 4], ops: 0 })
    };
}

impl Local {
    /// Runs `f` on this thread's magazines; None while they are borrowed or the thread is exiting.
    fn with<R>(f: impl FnOnce(&mut Local) -> R) -> Option<R> {
        LOCAL
            .try_with(|cell| cell.try_borrow_mut().ok().map(|mut local| f(&mut local)))
            .ok()
            .flatten()
    }

    /// A block of `class` from this magazine, refilled by one batch from `global`'s shared queue when empty.
    /// None: the shared queue had none either (a miss), or the class is never kept per thread.
    fn take(&mut self, global: &BufQueues, class: usize) -> Option<OutBuf> {
        self.tick(global);
        let cap = LOCAL_CAP.get(class).copied().unwrap_or(0);
        let batch = BATCH.get(class).copied().unwrap_or(0);
        if cap == 0 {
            return global.pop_shared(class);
        }
        let mag = self.mags.get_mut(class)?;
        if let Some(buf) = mag.pop() {
            return Some(buf);
        }
        for _ in 0..batch {
            let Some(buf) = global.pop_shared(class) else {
                break;
            };
            if let Some(over) = mag.push(buf, cap) {
                global.push_shared(over);
                break;
            }
        }
        mag.pop()
    }

    /// Keeps the all-zero block in `buf` (taken out of it), spilling one batch to `global`'s shared queue first
    /// when the magazine is full; a class never kept per thread goes straight to the shared queue.
    fn give(&mut self, global: &BufQueues, class: usize, buf: &mut Option<OutBuf>) {
        self.tick(global);
        let cap = LOCAL_CAP.get(class).copied().unwrap_or(0);
        let batch = BATCH.get(class).copied().unwrap_or(0);
        let Some(block) = buf.take() else {
            return;
        };
        let Some(mag) = self.mags.get_mut(class).filter(|_| cap != 0) else {
            global.push_shared(block);
            return;
        };
        if mag.len >= cap {
            for _ in 0..batch {
                if let Some(spilled) = mag.pop() {
                    global.push_shared(spilled);
                }
            }
        }
        if let Some(over) = mag.push(block, cap) {
            global.push_shared(over);
        }
    }

    fn tick(&mut self, global: &BufQueues) {
        self.ops += 1;
        if self.ops >= TRIM_EVERY {
            self.ops = 0;
            self.trim(global);
        }
    }

    /// The shrink: each class frees half (rounded up) of the blocks it held all window without using them,
    /// and, when it had any, one idle block of the shared queue; the window starts again at what it holds now.
    fn trim(&mut self, global: &BufQueues) {
        for (class, mag) in self.mags.iter_mut().enumerate() {
            let idle = mag.low.div_ceil(2);
            for _ in 0..idle {
                drop(mag.pop());
            }
            if idle != 0 {
                drop(global.pop_shared(class));
            }
            mag.low = mag.len;
        }
    }
}

impl Drop for Local {
    /// Thread exit: every block (all zero) back to the shared queue, or freed when it is full.
    fn drop(&mut self) {
        if let Some(global) = GLOBAL.get() {
            for mag in &mut self.mags {
                while let Some(buf) = mag.pop() {
                    global.push_shared(buf);
                }
            }
        }
    }
}

/// Where busbar-ffi hands back a chain's request block (`take_block`) once the chain's token retired and it zeroed
/// the request bytes: back to the global queue of its class, as a release does (a block of no class is
/// freed). The block is all zero when it arrives, so the release has nothing to wipe.
pub(crate) fn give_back(block: Vec<u8>) {
    BufQueues::global().release(OutBuf {
        buf: block,
        len: 0,
        high_water: 0,
        max_out: 0,
        secret: false,
    });
}

/// One thread's two sync buffers. A sync call borrows them in place for its length; a nested sync call on the same
/// thread finds them borrowed (C-NESTED) and takes fresh queued buffers instead.
struct SyncBufs {
    args: HostOut,
    out: HostOut,
}

std::thread_local! {
    /// The thread's sync buffers; their destructor zeroes and releases both at thread exit (HostOut's Drop).
    static SYNC: RefCell<SyncBufs> = const {
        RefCell::new(SyncBufs { args: HostOut::empty(), out: HostOut::empty() })
    };
}

/// After a sync call, on return and on unwind: zero what the call wrote and empty the buffer; a buffer that grew
/// past class 0 for a large answer is released to the buffer store (zeroed first: its class's magazine on this thread,
/// bounded by `LOCAL_CAP` and trimmed when unused), so the thread holds no large block in its sync
/// buffers and the next call takes a class-0 block. The next answer of up to 64 KiB grows into the
/// pooled block with no allocation; a larger block is freed here, so the next such answer allocates its
/// own.
fn settle(buf: &mut HostOut) {
    buf.reset();
    if buf.capacity() > CLASSES[0] {
        drop(core::mem::take(buf));
    }
}

/// A thread buffer lent to one sync call in place: ready for `max_out` on the way in, settled on the way out (on
/// return and on unwind).
struct Lent<'b>(&'b mut HostOut);

impl<'b> Lent<'b> {
    fn new(buf: &'b mut HostOut, max_out: usize) -> Self {
        if !buf.is_held() {
            *buf = BufQueues::global().acquire(max_out);
        }
        buf.set_max_out(max_out);
        Lent(buf)
    }
}

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        settle(self.0);
    }
}

/// Whether this thread's sync buffers can be reached at all (false only while the thread's locals are being
/// torn down at its exit).
fn reachable() -> bool {
    SYNC.try_with(|_| ()).is_ok()
}

/// Borrow this thread's reusable sync answer buffer (falling back to a fresh pooled buffer if nested/exiting).
pub fn sync_out<R>(max_out: usize, f: impl FnOnce(&mut HostOut) -> R) -> R {
    if !reachable() {
        return f(&mut BufQueues::global().acquire(max_out));
    }
    SYNC.with(|cell| match cell.try_borrow_mut() {
        Ok(mut bufs) => {
            let out = Lent::new(&mut bufs.out, max_out);
            f(&mut *out.0)
        }
        Err(_) => f(&mut BufQueues::global().acquire(max_out)),
    })
}

/// Borrow this thread's reusable sync `args` and `out` buffers; both are wiped on return/unwind and grown blocks released.
pub fn sync_bufs<R>(
    max_out: usize,
    f: impl FnOnce(&mut HostOut /* args */, &mut HostOut /* out */) -> R,
) -> R {
    if !reachable() {
        return f(
            &mut BufQueues::global().acquire(max_out),
            &mut BufQueues::global().acquire(max_out),
        );
    }
    SYNC.with(|cell| match cell.try_borrow_mut() {
        Ok(mut bufs) => {
            let SyncBufs { args, out } = &mut *bufs;
            let (args, out) = (Lent::new(args, max_out), Lent::new(out, max_out));
            f(&mut *args.0, &mut *out.0)
        }
        Err(_) => f(
            &mut BufQueues::global().acquire(max_out),
            &mut BufQueues::global().acquire(max_out),
        ),
    })
}

/// Buffers owned by one async chain (`req` and `out[0]` acquired up front; `out[1]` and `results` lazily on first Need).
#[derive(Default)]
pub struct ChainBufs {
    pub req: HostOut,
    pub out: [HostOut; 2],
    pub results: HostOut,
}
impl ChainBufs {
    pub fn acquire(max_out: usize) -> Self {
        let queues = BufQueues::global();
        ChainBufs {
            req: queues.acquire(max_out),
            out: [queues.acquire(max_out), HostOut::empty()],
            results: HostOut::empty(),
        }
    }
    /// Idempotent: acquires `out[1]` and `results` (class fitting `max_out`'s first class) if not held.
    pub fn on_need(&mut self, max_out: usize) {
        let queues = BufQueues::global();
        for buf in [&mut self.out[1], &mut self.results] {
            if !buf.is_held() {
                *buf = queues.acquire(max_out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{Records, tag};

    /// A pool of its own, so counters and queues are this test's alone.
    fn pool(inflight: u32) -> &'static BufQueues {
        Box::leak(Box::new(BufQueues::new(BufQueueCaps { inflight })))
    }

    fn all_zero(bytes: &[u8]) -> bool {
        bytes.iter().all(|&b| b == 0)
    }

    std::thread_local! {
        /// This thread's pops and pushes on any shared queue, `(pops, pushes)`.
        static SHARED: core::cell::Cell<(u64, u64)> = const { core::cell::Cell::new((0, 0)) };
    }

    pub(super) fn count_shared(pop: bool) {
        let _ = SHARED.try_with(|ops| {
            let (pops, pushes) = ops.get();
            ops.set(if pop {
                (pops + 1, pushes)
            } else {
                (pops, pushes + 1)
            });
        });
    }

    fn shared_ops() -> (u64, u64) {
        SHARED.with(core::cell::Cell::get)
    }

    /// A first-poll chain reuses its thread-local magazine with zero shared-queue CAS ops and zeroed blocks.
    #[test]
    fn a_chain_done_on_its_first_poll_takes_no_block_from_the_shared_queues() {
        const CHAINS: u64 = 64;
        drop(ChainBufs::acquire(1 << 20));
        let before = shared_ops();
        for _ in 0..CHAINS {
            let mut bufs = ChainBufs::acquire(1 << 20);
            assert!(all_zero(bufs.req.whole()) && all_zero(bufs.out[0].whole()));
            bufs.req
                .put(tag::TEXT, b"a request credential")
                .expect("fits");
            bufs.out[0]
                .put(tag::TEXT, b"an answer credential")
                .expect("fits");
            drop(bufs);
        }
        let after = shared_ops();
        assert_eq!(
            (after.0 - before.0, after.1 - before.1),
            (0, 0),
            "pops and pushes on the shared queues for {CHAINS} first-poll chains"
        );
    }

    /// The blocks of `class` this thread holds in front of the global queues.
    fn local_blocks(class: usize) -> usize {
        LOCAL.with(|cell| cell.borrow().mags[class].len)
    }

    /// One crossing of each per-thread pooled shape (classes 0 and 1): a first-poll chain (`req` staged
    /// and handed to busbar-ffi, `out[0]` answered), a request that grows to class 1, and a sync answer
    /// the host grows to class 1.
    fn one_round_of_every_class() {
        let mut bufs = ChainBufs::acquire(64 << 20);
        bufs.req
            .put(tag::TEXT, b"a request credential")
            .expect("fits");
        bufs.out[0]
            .put(tag::TEXT, b"an answer credential")
            .expect("fits");
        let (mut block, len) = bufs.req.take_block().expect("held");
        block[..len].fill(0);
        give_back(block);
        drop(bufs);
        let mut grown = BufQueues::global().acquire(64 << 20);
        grown
            .put(tag::TEXT, &vec![0xA5u8; CLASSES[0] + 1])
            .expect("grows");
        drop(grown);
        sync_out(64 << 20, |out| {
            out.put(tag::TEXT, &vec![0x5Au8; CLASSES[0] + 1])
                .expect("grows");
        });
    }

    /// Steady-state crossings of classes 0..=1 stay in thread-local magazines with zero shared-queue
    /// CAS ops, while 1 MiB class-2 blocks bypass per-thread retention to bound idle RSS.
    #[test]
    fn steady_crossings_of_every_class_do_no_cas_on_the_shared_queues() {
        const ROUNDS: u64 = 32;
        let (ops, class2_local) = std::thread::spawn(|| {
            one_round_of_every_class();
            let before = shared_ops();
            for _ in 0..ROUNDS {
                one_round_of_every_class();
            }
            let after = shared_ops();
            let mut large = BufQueues::global().acquire(64 << 20);
            large
                .put(tag::TEXT, &vec![0xA5u8; CLASSES[1] + 1])
                .expect("grows to class 2");
            drop(large);
            ((after.0 - before.0, after.1 - before.1), local_blocks(2))
        })
        .join()
        .expect("the rounds ran");
        assert_eq!(
            ops,
            (0, 0),
            "pops and pushes on the shared queues for {ROUNDS} steady rounds of classes 0-1"
        );
        assert_eq!(class2_local, 0, "class 2 must not be retained per-thread");
    }

    /// `grow` recycles class-sized blocks through the thread-local magazine, always returning zeroed storage.
    #[test]
    fn a_grow_takes_and_gives_its_blocks_through_the_pool() {
        std::thread::spawn(|| {
            let _ = BufQueues::global();
            let first = grow_take(CLASSES[1]).expect("a class-1 block");
            assert_eq!(first.len(), CLASSES[1]);
            assert!(all_zero(&first));
            let at = first.as_ptr().addr();
            grow_give(first);
            let again = grow_take(CLASSES[1]).expect("a class-1 block");
            assert_eq!(
                again.as_ptr().addr(),
                at,
                "the block given back is taken again"
            );
            assert!(all_zero(&again));
            grow_give(again);
            assert!(grow_take(CLASSES[1] + 8).is_none(), "no class");
        })
        .join()
        .expect("the thread ran");
    }

    /// After a burst, the blocks a thread's magazine does not use are freed, half of them each trim window.
    #[test]
    fn a_thread_returns_blocks_it_does_not_use() {
        let held = std::thread::spawn(|| {
            let burst: Vec<HostOut> = (0..16)
                .map(|_| BufQueues::global().acquire(1 << 20))
                .collect();
            drop(burst);
            assert!(local_blocks(0) > 1, "the burst's blocks are kept at first");
            for _ in 0..8192 {
                drop(BufQueues::global().acquire(1 << 20));
            }
            local_blocks(0)
        })
        .join()
        .expect("the thread ran");
        assert!(held <= 1, "{held} idle class-0 blocks still held");
    }

    #[test]
    fn flat_words_rollback_in_the_real_pooled_sink() {
        let mut out = HostOut {
            buf: Some(OutBuf::zeroed(20, 20)),
            queues: Some(pool(1)),
        };
        out.put(tag::TEXT, b"").unwrap();
        let prefix = out.bytes().to_vec();
        assert!(
            out.put_u32s(0x101, |words| {
                words.push(7)?;
                assert!(words.push(8).is_err());
                Ok(())
            })
            .is_err()
        );
        assert_eq!(out.bytes(), prefix);
        assert!(all_zero(&out.whole()[prefix.len()..]));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = out.put_u32s(0x101, |words| {
                words.push(9)?;
                std::panic::panic_any(())
            });
        }));
        assert!(result.is_err());
        assert_eq!(out.bytes(), prefix);
        assert!(all_zero(&out.whole()[prefix.len()..]));
    }

    #[test]
    fn a_fresh_buffer_is_class_zero_empty_and_all_zero() {
        let pool = pool(4);
        let buf = pool.acquire(1 << 20);
        assert!(buf.is_held());
        assert_eq!(buf.capacity(), CLASSES[0]);
        assert!(buf.bytes().is_empty());
        assert!(
            all_zero(buf.whole()),
            "a miss is allocated zeroed over its whole capacity"
        );
        assert_eq!(pool.misses(), 1);
        let empty = HostOut::default();
        assert!(!empty.is_held());
        assert_eq!(empty.capacity(), 0);
        assert!(empty.bytes().is_empty() && empty.whole().is_empty());
    }

    #[test]
    fn a_released_buffer_comes_back_zeroed_from_its_own_queue() {
        let pool = pool(4);
        let mut buf = pool.acquire(1 << 20);
        buf.put(tag::TEXT, b"a credential that must not outlive the call")
            .expect("fits");
        assert!(!buf.bytes().is_empty());
        drop(buf);
        let again = pool.acquire(1 << 20);
        assert_eq!(
            pool.misses(),
            1,
            "the second acquire reused the released block"
        );
        assert!(again.bytes().is_empty());
        assert!(all_zero(again.whole()), "release zeroed every written byte");
    }

    #[test]
    fn growth_walks_the_classes_copies_what_was_written_and_frees_only_zeroed_blocks() {
        let pool = pool(4);
        let mut buf = pool.acquire(64 << 20);
        let chunk = vec![0xA5u8; 60 << 10];
        let mut written = 0usize;
        let mut caps = Vec::new();
        while buf.capacity() < CLASSES[3] {
            buf.put(tag::TEXT, &chunk).expect("under max_out");
            written += 1;
            caps.push(buf.capacity());
            let len = buf.bytes().len();
            assert!(
                all_zero(&buf.whole()[len..]),
                "past the written bytes the block is zero"
            );
        }
        assert!(caps.contains(&CLASSES[1]) && caps.contains(&CLASSES[2]));
        let texts = Records::new(buf.bytes())
            .map(|rec| rec.expect("framed"))
            .filter(|rec| rec.tag == tag::TEXT && rec.body == chunk.as_slice())
            .count();
        assert_eq!(texts, written, "every record survived every copy");
        // The outgrown 4 KiB and 64 KiB blocks went back to their own queues, zeroed; the 1 MiB one is over
        // SHARED_RETENTION_CAP and was freed.
        let misses = pool.misses();
        for (class, &size) in CLASSES.iter().enumerate().take(2) {
            let reused = pool.take(size, 1 << 20);
            assert_eq!(reused.cap(), size);
            assert!(
                all_zero(&reused.buf),
                "class {class} block was zeroed before release"
            );
        }
        assert_eq!(pool.misses(), misses, "both are the released blocks");
    }

    #[test]
    fn a_write_past_max_out_is_full_and_changes_nothing() {
        let pool = pool(4);
        let mut buf = pool.acquire(CLASSES[0]);
        buf.put(tag::TEXT, &[1u8; 3000])
            .expect("fits the first block");
        let before = buf.bytes().to_vec();
        assert!(
            buf.put(tag::TEXT, &[2u8; 3000]).is_err(),
            "max_out is 4 KiB"
        );
        assert_eq!(buf.bytes(), before.as_slice());
        assert_eq!(buf.capacity(), CLASSES[0], "no growth over max_out");
    }

    /// max_out is the bound whatever the block holds: a max_out that is not a class size (128 KiB) is enforced
    /// after the writes under it grew the block to the 1 MiB class.
    #[test]
    fn a_write_past_max_out_is_full_when_the_block_is_larger() {
        let pool = pool(4);
        let max_out = 128 << 10;
        let chunk = vec![0xA5u8; 60 << 10];
        let mut buf = pool.acquire(max_out);
        buf.put_bytes(&chunk).expect("60 KiB is under max_out");
        buf.put_bytes(&chunk).expect("120 KiB is under max_out");
        assert_eq!(buf.capacity(), CLASSES[2], "the block grew to 1 MiB");
        let before = buf.bytes().to_vec();
        assert!(
            buf.put_bytes(&chunk).is_err(),
            "180 KiB is past a 128 KiB max_out though the block holds 1 MiB"
        );
        assert_eq!(buf.bytes(), before.as_slice(), "nothing changed");
        assert_eq!(buf.capacity(), CLASSES[2]);
        assert!(all_zero(&buf.whole()[before.len()..]));
    }

    /// `spare` is a writable window like any write: min(cap, max_out). After two 60 KiB writes under a 128 KiB
    /// max_out grew the block to 1 MiB, a spare of 64 KiB hands out the 8 KiB left under max_out, not 64 KiB.
    #[test]
    fn spare_past_max_out_hands_out_only_what_is_left_under_it() {
        let pool = pool(4);
        let max_out = 128 << 10;
        let chunk = vec![0xA5u8; 60 << 10];
        let mut buf = pool.acquire(max_out);
        buf.put_bytes(&chunk).expect("60 KiB is under max_out");
        buf.put_bytes(&chunk).expect("120 KiB is under max_out");
        assert_eq!(buf.capacity(), CLASSES[2], "the block grew to 1 MiB");
        let got = buf.spare(64 << 10).map_or(0, |window| window.len());
        assert_eq!(
            got,
            max_out - (120 << 10),
            "spare stops at max_out though the block holds 1 MiB"
        );
        buf.commit(64 << 10);
        assert!(buf.written() <= max_out, "nothing committed past max_out");
    }

    /// The same through `acquire_with`: a request that fills the block to 120 KiB of a 128 KiB max_out takes no
    /// further write, and one past max_out is refused outright.
    #[test]
    fn a_write_past_max_out_is_full_when_the_block_is_larger_through_acquire_with() {
        let pool = pool(4);
        let max_out = 128 << 10;
        let chunk = vec![0xA5u8; 60 << 10];
        let mut buf = pool
            .acquire_with(max_out, &vec![0x5Au8; 120 << 10])
            .expect("120 KiB is under max_out");
        assert_eq!(buf.capacity(), CLASSES[2], "the block grew to 1 MiB");
        let before = buf.bytes().to_vec();
        assert!(
            buf.put_bytes(&chunk).is_err(),
            "180 KiB is past a 128 KiB max_out though the block holds 1 MiB"
        );
        assert_eq!(buf.bytes(), before.as_slice(), "nothing changed");
        assert_eq!(buf.capacity(), CLASSES[2]);
        assert!(all_zero(&buf.whole()[before.len()..]));
        assert!(
            pool.acquire_with(max_out, &vec![0x5Au8; 180 << 10])
                .is_err(),
            "a request past max_out is Full"
        );
    }

    #[test]
    fn a_full_queue_frees_the_block_and_counts_it() {
        let pool = pool(1); // class 0 holds 4
        let bufs: Vec<HostOut> = (0..5).map(|_| pool.acquire(1 << 20)).collect();
        drop(bufs);
        assert_eq!(pool.drops(), 1);
        assert_eq!(pool.misses(), 5);
    }

    #[test]
    fn reset_zeroes_what_was_written_and_empties() {
        let pool = pool(4);
        let mut buf = pool.acquire(1 << 20);
        buf.put(tag::TEXT, b"secret").expect("fits");
        buf.reset();
        assert!(buf.bytes().is_empty());
        assert!(all_zero(buf.whole()));
        assert_eq!(buf.capacity(), CLASSES[0]);
    }

    #[test]
    fn truncate_zeroes_the_cut_tail() {
        let pool = pool(4);
        let mut buf = pool.acquire(1 << 20);
        buf.put(tag::TEXT, b"keep").expect("fits");
        let keep = buf.written();
        buf.put(tag::TEXT, b"drop this credential").expect("fits");
        buf.truncate(keep);
        assert_eq!(buf.written(), keep);
        assert!(all_zero(&buf.whole()[keep..]));
    }

    #[test]
    fn nested_and_framed_writes_parse_back() {
        let pool = pool(4);
        let mut buf = pool.acquire(1 << 20);
        buf.put_pair(tag::PAIR, "name", b"value").expect("pair");
        buf.put_fact(7, 9).expect("fact");
        buf.put_metric(3, 1, 2.5, &["a", "b"]).expect("metric");
        buf.put_nested(tag::TEXT, |n| n.put(tag::TEXT, b"inner"))
            .expect("nested");
        let tags: Vec<u16> = Records::new(buf.bytes())
            .map(|rec| rec.expect("framed").tag)
            .collect();
        assert_eq!(tags, [tag::PAIR, tag::FACT, tag::METRIC, tag::TEXT]);
        let pair = Records::new(buf.bytes())
            .next()
            .and_then(Result::ok)
            .and_then(|rec| rec.pair().ok());
        assert_eq!(pair, Some(("name", &b"value"[..])));
    }

    #[test]
    fn nested_writes_in_place_match_the_reply_encoding_and_a_full_one_leaves_nothing() {
        let pool = pool(4);
        let mut buf = pool.acquire(1 << 20);
        let mut reply = crate::records::Reply::new();
        buf.put_metric(3, 1, 2.5, &["a", "b"]).expect("metric");
        reply.put_metric(3, 1, 2.5, &["a", "b"]).expect("metric");
        buf.put_nested(tag::TEXT, |n| {
            n.put(tag::TEXT, b"inner")?;
            n.put_nested(tag::TEXT, |m| m.put_fact(7, 9))
        })
        .expect("nested");
        reply
            .put_nested(tag::TEXT, |n| {
                n.put(tag::TEXT, b"inner")?;
                n.put_nested(tag::TEXT, |m| m.put_fact(7, 9))
            })
            .expect("nested");
        assert_eq!(
            buf.bytes(),
            reply.as_bytes(),
            "the same records, byte for byte"
        );

        let mut small = pool.acquire(CLASSES[0]);
        small.put(tag::TEXT, b"keep").expect("fits");
        let keep = small.bytes().to_vec();
        let full = small.put_nested(tag::TEXT, |n| n.put(tag::TEXT, &[0xA5u8; 8 << 10]));
        assert!(full.is_err(), "max_out is 4 KiB");
        assert_eq!(
            small.bytes(),
            keep.as_slice(),
            "the half-written record is gone"
        );
        assert!(
            all_zero(&small.whole()[keep.len()..]),
            "and its bytes were zeroed"
        );
    }

    #[test]
    fn a_lent_buffer_comes_back_with_its_capacity() {
        let mut buf = BufQueues::global().acquire(1 << 20);
        let cap = buf.capacity();
        assert_eq!(buf.lend(|lease| lease.len()), Some(0));
        assert_eq!(buf.capacity(), cap);
        assert!(buf.bytes().is_empty());
        assert!(all_zero(buf.whole()));
        assert_eq!(
            HostOut::default().lend(|_| ()),
            None,
            "an empty handle lends nothing"
        );
    }

    #[test]
    fn sync_buffers_are_reset_after_every_call_and_after_an_unwind() {
        sync_bufs(1 << 20, |args, out| {
            args.put(tag::TEXT, b"hook view").expect("fits");
            out.put(tag::TEXT, b"a credential").expect("fits");
        });
        sync_bufs(1 << 20, |args, out| {
            assert!(args.bytes().is_empty() && out.bytes().is_empty());
            assert!(all_zero(args.whole()) && all_zero(out.whole()));
        });
        let unwound = std::panic::catch_unwind(|| {
            sync_bufs(1 << 20, |_, out| {
                out.put(tag::TEXT, b"written before the panic")
                    .expect("fits");
                panic!("a host-side panic mid-call");
            })
        });
        assert!(unwound.is_err());
        sync_bufs(1 << 20, |_, out| {
            assert!(
                out.bytes().is_empty() && all_zero(out.whole()),
                "reset on unwind too"
            );
        });
    }

    #[test]
    fn a_nested_sync_call_gets_fresh_buffers() {
        sync_bufs(1 << 20, |_, outer| {
            outer.put(tag::TEXT, b"outer").expect("fits");
            sync_bufs(1 << 20, |_, inner| {
                assert!(inner.bytes().is_empty());
                inner.put(tag::TEXT, b"inner").expect("fits");
            });
            let tags = Records::new(outer.bytes()).count();
            assert_eq!(tags, 1, "the nested call left the outer buffer intact");
        });
    }

    #[test]
    fn a_sync_buffer_that_grew_past_class_one_is_swapped_for_class_zero() {
        sync_bufs(64 << 20, |_, out| {
            out.put(tag::TEXT, &vec![1u8; CLASSES[1] + 1])
                .expect("grows");
            assert_eq!(out.capacity(), CLASSES[2]);
        });
        sync_bufs(64 << 20, |_, out| {
            assert_eq!(out.capacity(), CLASSES[0], "no thread pins a large block");
        });
    }

    #[test]
    fn a_sync_answer_buffer_that_grew_at_all_is_released_not_kept() {
        sync_out(64 << 20, |out| {
            out.put(tag::TEXT, &vec![1u8; CLASSES[0] + 1])
                .expect("grows");
            assert_eq!(out.capacity(), CLASSES[1]);
        });
        sync_out(64 << 20, |out| {
            assert_eq!(
                out.capacity(),
                CLASSES[0],
                "the sync buffer keeps no grown block"
            );
            assert!(all_zero(out.whole()));
        });
    }

    #[test]
    fn a_lend_zeroes_host_bytes_not_yet_reset_and_no_more() {
        let mut buf = BufQueues::global().acquire(1 << 20);
        buf.put(tag::TEXT, b"a request the host staged")
            .expect("fits");
        assert_eq!(buf.lend(|lease| lease.len()), Some(0));
        assert!(buf.bytes().is_empty() && all_zero(buf.whole()));
    }

    #[test]
    fn a_taken_block_holds_only_its_written_bytes_and_comes_back_to_the_pool() {
        let mut buf = BufQueues::global().acquire(1 << 20);
        buf.put(tag::TEXT, b"request").expect("fits");
        let written = buf.bytes().len();
        // Written into spare room but never committed: exposed, not part of the request.
        buf.spare(64).expect("room").fill(0xAA);
        let (block, len) = buf.take_block().expect("a held block");
        assert!(!buf.is_held(), "the handle is empty after");
        assert_eq!(len, written);
        assert!(all_zero(&block[len..]), "exposed spare bytes are zeroed");
        let mut zeroed = block;
        zeroed[..len].fill(0);
        give_back(zeroed);
    }

    #[test]
    fn chain_buffers_take_two_then_two_more_on_the_first_need() {
        let mut bufs = ChainBufs::acquire(1 << 20);
        assert!(bufs.req.is_held() && bufs.out[0].is_held());
        assert!(!bufs.out[1].is_held() && !bufs.results.is_held());
        bufs.on_need(1 << 20);
        assert!(bufs.out[1].is_held() && bufs.results.is_held());
        bufs.results.put(tag::TEXT, b"x").expect("fits");
        bufs.on_need(1 << 20);
        assert!(!bufs.results.bytes().is_empty(), "on_need is idempotent");
        let empty = ChainBufs::default();
        assert!(!empty.req.is_held() && !empty.out[0].is_held());
    }

    #[test]
    fn sixteen_mib_blocks_are_never_retained_and_shared_retention_is_byte_bounded() {
        let pool = pool(1024);
        let mut big = pool.acquire(64 << 20);
        big.put_bytes(&vec![0x11u8; CLASSES[2] + 1])
            .expect("grows to 16 MiB");
        assert_eq!(big.capacity(), CLASSES[3]);
        drop(big);
        assert_eq!(
            pool.retained_bytes(),
            CLASSES[0],
            "only the outgrown class-0 block is retained; 16 MiB blocks are never retained"
        );
        assert_eq!(pool.drops(), 1);

        // Release far more of classes 2, 1 and 0 than the cap: what is kept stays within SHARED_RETENTION_CAP.
        let mut held = Vec::new();
        for _ in 0..6 {
            held.push(pool.take(CLASSES[2], 64 << 20));
        }
        for _ in 0..80 {
            held.push(pool.take(CLASSES[1], 64 << 20));
        }
        for _ in 0..600 {
            held.push(pool.take(CLASSES[0], 64 << 20));
        }
        for buf in held {
            pool.release(buf);
        }
        assert!(
            pool.retained_bytes() <= SHARED_RETENTION_CAP,
            "retained {} > cap {}",
            pool.retained_bytes(),
            SHARED_RETENTION_CAP
        );
    }

    #[test]
    fn no_uninitialised_storage_in_this_file() {
        let source = include_str!("out_bufs.rs");
        let code: String = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .take_while(|line| !line.starts_with("#[cfg(test)]"))
            .collect::<Vec<_>>()
            .join("\n");
        for banned in [
            "with_capacity",
            "set_len",
            "MaybeUninit",
            ".reserve(",
            "realloc",
        ] {
            assert!(!code.contains(banned), "out_bufs.rs uses {banned}");
        }
    }

    /// An idle worker frees its own blocks and leaves the queues the other workers draw from alone.
    #[test]
    fn flush_local_never_touches_the_shared_queues() {
        std::thread::spawn(|| {
            sync_out(1 << 20, |_| ());
            drop(BufQueues::global().acquire(1 << 20));
            assert!(local_blocks(0) > 0);
            let before = shared_ops();
            BufQueues::flush_local();
            assert_eq!(shared_ops(), before, "a local flush popped shared blocks");
            assert_eq!(local_blocks(0), 0);
            assert!(!SYNC.with(|cell| cell.borrow().out.is_held()));
        })
        .join()
        .expect("the thread ran");
    }

    #[test]
    fn host_out_append_secret_marks_buffer_and_survives_growth() {
        let mut out = BufQueues::global().acquire(1 << 20);
        let secret = [0x5au8; 5000];
        assert!(out.room(secret.len()).is_ok());
        out.append_secret(&secret);
        assert!(out.buf.as_ref().is_some_and(|b| b.secret));
        assert!(out.room(CLASSES[1]).is_ok(), "grows holding the secret");
        assert!(
            out.buf.as_ref().is_some_and(|b| b.secret),
            "a growth keeps the mark"
        );
        assert_eq!(out.bytes(), &secret[..]);
        out.reset();
        assert!(out.buf.as_ref().is_some_and(|b| !b.secret));
        assert!(out.whole().iter().all(|&b| b == 0));
    }

    #[test]
    fn flush_shared_pops_every_shared_class() {
        let _ = BufQueues::global();
        let before = shared_ops().0;
        BufQueues::flush_shared();
        assert!(shared_ops().0 >= before + 3, "one pop or more per class");
    }
}

#[cfg(test)]
#[path = "out_bufs_tests.rs"]
mod side_tests;
