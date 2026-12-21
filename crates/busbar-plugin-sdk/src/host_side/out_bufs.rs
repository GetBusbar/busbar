// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-owned output buffers and the process-wide buffer queues (IF §10.1; W1-H1).
//!
//! UNSAFE-MIN r3.1 (owner-approved, later than the IF): an entry's out buffer reaches the plugin only as a
//! busbar-ffi `OutLease`, which owns a `Vec<u8>` for the entry and does `grow` itself. So an `OutBuf` is backed
//! by a `Vec<u8>` allocated zeroed over its whole length (`vec![0u8; cap]` is `alloc_zeroed`), where the IF wrote
//! `Vec<u64>`: the records reader copies every Pod out (`read_from_prefix`), so no reader relies on the 8-byte
//! alignment, and a `Vec<u64>` cannot be handed to busbar-ffi without a copy. `HostOut::lend` moves the buffer
//! into the lease for one entry and takes it back after (`OutLease::into_buf`), applying the plugin-stated length
//! through the H1/H2 clamp. The buffer's length is its capacity (`own_cap`, host state); nothing here calls
//! `with_capacity`, `reserve`, `set_len` or `MaybeUninit` (C-ZEROIZE-FRESH).

use core::cell::RefCell;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;

use crate::ffi::host::OutLease;
use crossbeam_queue::ArrayQueue;

use crate::records::{Full, RawWrite, Writer};

/// The four class sizes (§10.1): 4 KiB, 64 KiB, 1 MiB, 16 MiB. One definition: busbar-ffi's, whose `grow` grows to
/// them (HOT-3 B).
pub(crate) use crate::ffi::host::CLASSES;

/// The class whose size is exactly `cap`, if any.
fn class_of(cap: usize) -> Option<usize> {
    CLASSES.iter().position(|&size| size == cap)
}

/// Zeroes `bytes` using the shared safe block wipe (`fill(0)` + `zeroize::optimization_barrier`).
fn wipe(bytes: &mut [u8]) {
    crate::secure::wipe(bytes);
}

/// Host-owned, 8-aligned. `max_out` from describe, clamped. Tracks a high-water mark of bytes written since the
/// last reset: by the host directly, and by the plugin as the host learns it (`out.len` on every return,
/// `len + need` on every `grow`). **Round 13 (r4 H1/H2), the mark is the host's, never the plugin's:** every
/// update is `high_water = min(own_cap, max(high_water, min(v, own_cap)))`, where `own_cap` is this buffer's
/// capacity from host state (never `out.cap`) and `v` is the plugin-stated value: `out.len` on return, or
/// `len.checked_add(need)` on `grow` (an overflow is treated as `own_cap`). A `grow` refused over max_out, or one
/// whose `checked_add` overflowed, still applies that update (so `high_water ≤ own_cap`) and changes nothing
/// else. Every zeroing below covers `[0, min(high_water, own_cap))` and nothing past it, so no plugin-written
/// value can make the host write outside its own allocation. abi's plugin-side Writer only appends, and on `Err` the shim zeroes what it
/// wrote before `len = 0` (§6.4 step 2), so `[high_water, cap)` holds no byte written since the last zeroing
/// (round 6: the capacity is never counted as exposed, so zeroing stays O(bytes written)). Implements `Writer` (so the §8.8 encoders write into it). Capacity is always one of
/// the four class sizes (4 KiB, 64 KiB, 1 MiB, 16 MiB) or, above 16 MiB (store only, ≤ max_out), exact.
/// **Growth** (Host::grow, a Writer write past capacity, NeedOut appends): take a buffer of the smallest class
/// that fits `len + need` from the queues (or allocate one), copy `[0, min(len, own_cap))`, zero the old buffer over
/// `[0, high_water)`, release the old buffer to its own class queue, carry `high_water = min(len, own_cap)` over.
/// Never `Vec::reserve`/`realloc` (I11). Over max_out: no growth, `grow` returns false.
/// **Round 23 (binding r4 H2, ABI-DECISION.md:215 "zero-initialized on growth, so no uninitialised byte is ever
/// read"), normative: every OutBuf allocation is zeroed over its whole capacity** (`vec![0u64; cap / 8]`, which
/// is `alloc_zeroed`: fresh pages from the OS cost no write), on a queue miss, on growth into a class whose queue
/// is empty, and for the exact-size store buffers above 16 MiB. `Vec::with_capacity` (or `set_len`, or
/// `MaybeUninit` storage) exposed as `cap` is forbidden: the host parses `[0, min(out.len, own_cap))` with
/// `out.len` set by the plugin, and only `[0, high_water)` is ever re-zeroed, so the claims below that
/// `[high_water, cap)` holds no byte written since the last zeroing and that no stale byte can be parsed hold
/// only because every block starts all zero and every reuse re-zeroes what was written. A plugin that answers
/// `len = cap` without writing makes the host read zeros, never old heap (another request's credential) and never
/// uninitialised memory (UB). C-ZEROIZE-FRESH (§14).
pub struct OutBuf {
    /// The block; its length is its capacity (`own_cap`) and every byte of it was initialised to zero.
    buf: Vec<u8>,
    /// Bytes written (host) or stated (plugin, clamped to `own_cap`).
    len: usize,
    /// The furthest byte written or exposed since the last zeroing, never past `own_cap`.
    high_water: usize,
    max_out: usize,
}

impl OutBuf {
    /// A fresh block of `cap` bytes, all zero.
    fn zeroed(cap: usize, max_out: usize) -> OutBuf {
        OutBuf {
            buf: vec![0u8; cap],
            len: 0,
            high_water: 0,
            max_out,
        }
    }

    fn cap(&self) -> usize {
        self.buf.len()
    }

    /// `high_water = min(own_cap, max(high_water, min(v, own_cap)))` (round 13).
    fn raise(&mut self, v: usize) {
        let cap = self.cap();
        self.high_water = self.high_water.max(v.min(cap)).min(cap);
    }

    /// Zeroes `[0, min(max(len, high_water), own_cap))` and empties the buffer.
    fn clear(&mut self) {
        let end = self.len.max(self.high_water).min(self.cap());
        if let Some(touched) = self.buf.get_mut(..end) {
            wipe(touched);
        }
        self.len = 0;
        self.high_water = 0;
    }
}

/// A queued OutBuf. Drop zeroes `[0, high_water)` (I11: credentials pass through every kind's buffers — WRITE
/// args, FETCH headers, SET_HEADER, STATE, STORE values; O(bytes written)) and releases it to the queue of
/// **its current class** (a buffer that grew is in the larger class's queue, never the class it started in),
/// from whatever thread drops it. A buffer never exposes bytes past its own capacity (the host reads
/// `min(out.len, own_cap)`, r4 H2; `own_cap` from host state), so neither stale bytes nor memory past the block
/// can be parsed. Every HostOut handed to an
/// entry has ≥ 4 KiB capacity, so a FAIL record always fits (§3.2).
#[derive(Default)]
pub struct HostOut {
    buf: Option<OutBuf>,
    /// The queues it returns to (`BufQueues::global()` when none: a handle built by `Default` holds no buffer).
    queues: Option<&'static BufQueues>,
}
impl HostOut {
    /// The empty handle, usable in a `const` thread-local.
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
    // zeroes [0, high_water), len = 0
    pub fn reset(&mut self) {
        if let Some(held) = &mut self.buf {
            held.clear();
        }
    }
    /// The block and the bytes written, out of the handle (empty after): a chain's request, lent to busbar-ffi
    /// until the chain's token retires (`proxy::staged`). Anything exposed past the written bytes is zeroed here,
    /// so the block holds data only in `[0, len)`, which busbar-ffi zeroes before it hands the block to `give_back`.
    pub(crate) fn take_block(&mut self) -> Option<(Vec<u8>, usize)> {
        let mut held = self.buf.take()?;
        let len = held.len.min(held.cap());
        let end = held.high_water.min(held.cap()).max(len);
        if let Some(tail) = held.buf.get_mut(len..end) {
            wipe(tail);
        }
        Some((core::mem::take(&mut held.buf), len))
    }
    /// Appends `bytes` as they are, no record head: a request argument the interface states as plain bytes (a
    /// store `clock`'s 16-byte dataset, ABI-MIN3-INTERFACE §8.8). Full: nothing changed.
    pub fn put_bytes(&mut self, bytes: &[u8]) -> Result<(), Full> {
        self.room(bytes.len())?;
        self.append(bytes);
        Ok(())
    }
    /// Round 9: false for the empty handle (`HostOut::default()`: no buffer, Drop does nothing, no queue op).
    pub fn is_held(&self) -> bool {
        self.buf.is_some()
    }
    /// The buffer's own capacity (host state, `own_cap`); 0 for the empty handle.
    pub fn capacity(&self) -> usize {
        self.buf.as_ref().map_or(0, OutBuf::cap)
    }
    /// The whole block, `[0, own_cap)`: a host-side view for the zeroing checks (C-ZEROIZE*). Never handed to
    /// a plugin and never parsed: answers are read through `bytes()`.
    pub fn whole(&self) -> &[u8] {
        self.buf
            .as_ref()
            .map_or(&[][..], |held| held.buf.as_slice())
    }

    /// Sets the growth cap (describe's `max_out`, clamped by core) for the next use.
    pub(crate) fn set_max_out(&mut self, max_out: usize) {
        if let Some(held) = &mut self.buf {
            held.max_out = max_out;
        }
    }

    /// Lends the buffer to one entry as busbar-ffi's `OutLease` (which grows it within `max_out`), runs `call`,
    /// and takes the buffer back with the plugin-stated length clamped to the buffer's own capacity (r4 H2;
    /// round 13's mark update). The block is lent as it is (`OutLease::clean`): a held block is all zero,
    /// because it was allocated zeroed and every use was wiped over its mark when it was reset or released, so
    /// the lease does not zero it a second time. The mark is the length the plugin stated (and what `grow`
    /// exposed): the host relies on the plugin writing only within it, which the SDK's `Out` always does; what
    /// the host guarantees and what it relies on are set out on `OutLease::clean`. None: the handle is empty, or the thread's ACTIVE
    /// stack is full (busbar-ffi `DEPTH`); the handle is then empty and the block freed (it holds only zeros).
    /// If `call` unwinds, the lease's Drop zeroes the buffer and the handle stays empty.
    pub(crate) fn lend<R>(&mut self, call: impl FnOnce(&mut OutLease) -> R) -> Option<R> {
        let mut held = self.buf.take()?;
        if held.len != 0 || held.high_water != 0 {
            // Host writes not yet reset (a request staged in this buffer): zero them before the plugin sees it.
            held.clear();
        }
        let block = core::mem::take(&mut held.buf);
        let mut lease = OutLease::clean(block, held.max_out)?;
        let answer = call(&mut lease);
        let (block, len) = lease.into_buf();
        held.buf = block;
        held.len = len.min(held.cap());
        held.high_water = 0;
        held.raise(len);
        self.buf = Some(held);
        Some(answer)
    }

    fn queues(&self) -> &'static BufQueues {
        self.queues.unwrap_or_else(BufQueues::global)
    }

    /// Up to `n` writable bytes after the written ones (grown like any write, within max_out), counted as
    /// exposed (the mark covers them) so a handler that writes into them and commits less still has every
    /// byte it wrote zeroed. Every `n` goes through `room` (max_out first); without room for all of it, the
    /// window is what is left of min(cap, max_out). None: the handle is empty.
    pub(crate) fn spare(&mut self, n: usize) -> Option<&mut [u8]> {
        let n = match self.room(n) {
            Ok(()) => n,
            Err(Full) => self.buf.as_ref().map_or(0, |held| {
                held.cap().min(held.max_out).saturating_sub(held.len)
            }),
        };
        let held = self.buf.as_mut()?;
        let end = held.len.checked_add(n)?;
        held.raise(end);
        held.buf.get_mut(held.len..end)
    }
    /// Counts `n` bytes of the last `spare` as written.
    pub(crate) fn commit(&mut self, n: usize) {
        if let Some(held) = self.buf.as_mut() {
            held.len = (held.len + n).min(held.high_water);
        }
    }
}

impl RawWrite for HostOut {
    fn written(&self) -> usize {
        self.buf.as_ref().map_or(0, |held| held.len)
    }
    /// Growth (§10.1): the smallest class that fits `len + need` (or an exact zeroed block above 16 MiB), the
    /// written bytes copied over, the old block zeroed over what was written and released to its own class.
    /// Never `reserve`/`realloc` (I11). Over max_out: Full, nothing changed, whatever the block holds (max_out is
    /// checked first: a block grown to a class larger than max_out gives no room past it). An empty handle has no
    /// room.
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
            dst.copy_from_slice(src);
        }
        grown.len = held.len;
        grown.raise(held.len);
        let old = core::mem::replace(held, grown);
        queues.release(old);
        Ok(())
    }
    fn append(&mut self, bytes: &[u8]) {
        let Some(held) = self.buf.as_mut() else {
            assert!(bytes.is_empty(), "a write into an empty HostOut");
            return;
        };
        let end = held.len + bytes.len();
        let Some(dst) = held.buf.get_mut(held.len..end) else {
            panic!("a record write past the room it made");
        };
        dst.copy_from_slice(bytes);
        held.len = end;
        held.raise(end);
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

/// Every write goes through records.rs's own sink helpers, in place: a whole record (`put_parts`), or a nested
/// record opened, filled and back-patched in this buffer (`put_nested_in`, `put_metric_in`), with no scratch
/// allocation on the §8.8 encoder path. A nested write that runs out of room is truncated, which zeroes it.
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

/// Global byte cap across all shared free queues (`BufQueues`): 1 MiB. Blocks above 1 MiB
/// (including 16 MiB class-3 blocks) are never retained in the shared queues.
pub const SHARED_RETENTION_CAP: usize = 1 << 20;

/// BufQueues sizing. `inflight` = the number of concurrently live async chains the queues keep allocation-free
/// (default 1,024; boot sets it ≥ the connector's request concurrency limit).
/// Each live chain holds at most 4 buffers (§10.1 ChainBufs; round 9: 2 until its first NEED), almost always class 0.
/// Queue capacities: class 0 (4 KiB) = min(4 × inflight, 128); class 1 (64 KiB) = clamp(inflight / 4, 1, 16);
/// class 2 (1 MiB) = 1; class 3 (16 MiB) is never retained. Total shared retention across all classes is hard-capped
/// at [`SHARED_RETENTION_CAP`] (2 MiB), plus per-thread magazines (`LOCAL_CAP`), trimmed when unused and flushed on idle.
#[derive(Clone, Copy, Debug)]
pub struct BufQueueCaps {
    pub inflight: u32,
}
impl Default for BufQueueCaps {
    fn default() -> Self {
        BufQueueCaps { inflight: 1024 }
    }
}

/// The process-wide buffer queues: one bounded lock-free MPMC queue (`crossbeam_queue::ArrayQueue<OutBuf>`,
/// AGREED 209: a crate, not ours) per retained size class (4 KiB, 64 KiB, 1 MiB), bounded both per class and
/// by total retained bytes ([`SHARED_RETENTION_CAP`]). acquire = a block of the class that fits (a miss
/// allocates, zeroed over the whole capacity, round 23; counted in [`BufQueues::misses`]);
/// release = zero the prefix, then back to the buffer's current class, or free the buffer when that queue
/// is full or the byte cap is reached (counted in [`BufQueues::drops`]). 16 MiB blocks and larger are never queued.
/// Buffers carry no thread affinity, so a chain that starts on worker A and ends on worker B returns its buffers to B.
/// BUFQ-REST: each thread keeps a magazine of classes 0..=2 in front of the global queues ([`Local`]; at most
/// [`LOCAL_CAP`] blocks a class, 1,344 KiB a thread), already zeroed by the release, and moves blocks to and from
/// the shared queues one [`BATCH`] at a time; every [`TRIM_EVERY`] takes and releases a thread frees what it held
/// unused, and one idle block of the shared queue with it, so the store shrinks after a load goes away.
pub struct BufQueues {
    queues: [ArrayQueue<OutBuf>; 3],
    retained_bytes: AtomicUsize,
    max_retained_bytes: usize,
    misses: AtomicU64,
    drops: AtomicU64,
}

static GLOBAL: OnceLock<BufQueues> = OnceLock::new();

/// HOT-3 B, busbar-ffi `grow`'s take: a block of exactly the class `size` from the global queues (this thread's
/// magazine first; a miss allocates it zeroed and is counted), all zero. None for a size that is no class.
fn grow_take(size: usize) -> Option<Vec<u8>> {
    class_of(size)?;
    let mut buf = BufQueues::global().take(size, 0);
    Some(core::mem::take(&mut buf.buf))
}

/// HOT-3 B, busbar-ffi `grow`'s give: the block it outgrew, which it wiped whole, back to the global queues (a
/// block of no class, or one whose queue is full, is freed and counted in `drops`).
fn grow_give(block: Vec<u8>) {
    BufQueues::global().release(OutBuf {
        buf: block,
        len: 0,
        high_water: 0,
        max_out: 0,
    });
}

/// C-CANCEL-OPEN (IF §14 round 8: queues instrumented to record acquire and release): one block leaving or coming
/// back to the queues, as the process's [`observe_bufs`] observer sees it, on the thread that moved it.
#[derive(Clone, Copy, Debug)]
pub enum BufEvent<'a> {
    /// A block left the queues for an acquire or a growth (popped, or allocated zeroed on a miss): its address.
    Taken { block: usize },
    /// A block came back: its address and its whole bytes, after the release zeroed what it exposed and before it
    /// is pushed to its queue or freed.
    Released { block: usize, bytes: &'a [u8] },
}

static OBSERVER: OnceLock<for<'a> fn(BufEvent<'a>)> = OnceLock::new();

/// Installs the process's one buffer observer (a conformance probe: production installs none, and every take and
/// release then costs one load). The first call wins; later ones are ignored.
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
    /// Drops all blocks cached in this thread's magazines and sync buffers, and drains idle blocks
    /// from the shared queues so an idle worker returns freed pages to the allocator.
    pub fn flush_local() {
        let _ = LOCAL.try_with(|cell| {
            if let Ok(mut local) = cell.try_borrow_mut() {
                for mag in &mut local.mags {
                    while mag.pop().is_some() {}
                    mag.low = 0;
                }
                local.ops = 0;
            }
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
            // HOT-3 B: busbar-ffi's `grow` takes and returns its blocks here (installed once, with the queues).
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
    /// Buffers freed because their class queue was full, or because they are not a class size (above 16 MiB, or
    /// a block busbar-ffi's `grow` sized).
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
    /// exceeding [`SHARED_RETENTION_CAP`], or an unretained block size (16 MiB and above) frees it.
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

/// BUFQ-REST: how many blocks of each class one thread keeps in front of the global queues (its magazine):
/// 8 x 4 KiB + 1 x 64 KiB + 1 x 1 MiB (only if a >64 KiB payload ran on this thread), flushed when idle.
const LOCAL_CAP: [usize; 4] = [8, 1, 1, 0];

/// How many blocks a thread moves to or from the shared queue of a class at once: half its magazine (at least
/// one), so a thread that only takes, or only releases, goes to the shared queue once per batch (a run of
/// back-to-back CAS on lines it then holds, not one transfer of the line per block).
const BATCH: [usize; 4] = [4, 1, 1, 0];

/// The largest of [`LOCAL_CAP`]: one magazine's storage.
const MAG: usize = 8;

/// Every this many takes and releases on a thread, its magazines give back what they did not use (the
/// shrink: [`Local::trim`]).
const TRIM_EVERY: u32 = 1024;

/// One class's blocks on one thread: a stack of all-zero blocks, and the fewest it held since the last trim.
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

    /// Keeps `buf` under `cap` (≤ [`MAG`]); `Some(buf)` back when there is no room.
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

/// HOT-1 #9, BUFQ-REST: one thread's magazines of the global queues, one per class, so a crossing that starts
/// and ends on one worker takes and returns its blocks with no CAS on a line every core shares. A magazine that
/// is empty refills one [`BATCH`] from the shared queue; one that is full spills one [`BATCH`] to it; each holds
/// at most [`LOCAL_CAP`] blocks. **Shrink:** every [`TRIM_EVERY`] takes and releases on the thread, each class
/// frees half of the blocks it never used since the last trim (its low-water mark), and, when it had any, frees
/// one idle block of the shared queue too, so neither the thread's blocks nor the shared queue's outlive a load
/// that went away. **Wipes:** a magazine holds only blocks that came through [`BufQueues::release`], which zeroed
/// what they exposed before they got here: a block here is all zero exactly as one in the shared queue is, and
/// no wipe moves (the zeroing stays at `release`, `HostOut::reset`, `HostOut`'s Drop and busbar-ffi before
/// `give_back`); a trim frees all-zero blocks. At thread exit every block goes back to the shared queue.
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
/// bounded by `LOCAL_CAP` and trimmed when unused), so the thread holds no large block in its sync buffers, the
/// next large answer on it grows into a pooled block with no allocation, and the next call takes a class-0 block.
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

/// `sync_bufs` for a sync call with no records argument (transport session methods, plane steps, auth `verify`):
/// only the thread's answer buffer is lent, in place, and settled, under the same rules (nested, or the thread
/// exiting: a fresh queued buffer).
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

/// Sync calls: each thread keeps two HostOuts in a thread-local for its sync entries (a sync call never
/// crosses a thread, I5): `args` for a records argument core encodes (hook view, render arg, transport event)
/// and `out` for the answer. Taken from `BufQueues::global()` once; no queue op per sync call. A thread-local buffer
/// that grew past class 0 for a large answer is zeroed and released to the store after the call (`settle`), so no
/// sync buffer keeps a large block; the next call takes a class-0 block from the queues.
/// **Per-call zeroing (round 6, I11):** when `f` returns (so every `Answer` borrowing `out` is gone, which the
/// borrow checker enforces), both buffers are `reset()`: zero `[0, min(max(len, high_water), own_cap))` and `len = 0`, where
/// `high_water` is the furthest byte this call wrote or exposed through `grow` (reset to 0 by `reset`). That is
/// O(bytes the call touched), never the 4 KiB capacity: a no-op `verify` answer zeroes about 100 bytes, inside
/// the 22 ns gate. A failed call's discarded bytes were already zeroed plugin-side (§6.4 step 2), so a credential
/// a sync method wrote never outlives its call in either case. The thread-local holder's destructor zeroes and
/// releases both on thread exit. Nested sync entries on one thread (C-NESTED) take fresh buffers from the queues
/// instead (zeroed on Drop as usual).
pub fn sync_bufs<R>(
    max_out: usize,
    f: impl FnOnce(&mut HostOut /* args */, &mut HostOut /* out */) -> R,
) -> R {
    // Nested, or the thread is exiting: fresh buffers, zeroed and released on drop.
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

/// The buffers one async chain owns, all from `BufQueues::global()`: `req` (the §8.8 request records), `out` (two,
/// ping-pong) and `results` (NEED_RES). **Round 9: at most 4, lazily.** `acquire` pops `req` and `out[0]` only
/// (2 queue ops); `out[1]` and `results` stay empty handles until the driver's first NEED calls `on_need`, which
/// pops both (2 more). A never-NEED chain therefore does 2 pops at start and 2 pushes at drop. Empty handles drop
/// as no-ops, so every Drop order of §10.5 is unchanged.
// Default: four empty handles.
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

    /// HOT-1 #9: a chain done on its first poll (`req` and `out[0]` taken, the answer written, both dropped)
    /// takes and returns its blocks on its own thread: after the thread's first chain, no pop and no push on the
    /// process-wide queues, whose head and tail lines every core shares. Every block it is handed is still all
    /// zero (the release zeroed what the last chain wrote).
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

    /// One crossing of each pooled shape, all on the global queues: a first-poll chain (`req` staged and handed to
    /// busbar-ffi, `out[0]` answered), a request that grows to class 1, one that grows to class 2, and a sync
    /// answer the host grows to class 1.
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
        for size in [CLASSES[0] + 1, CLASSES[1] + 1] {
            let mut grown = BufQueues::global().acquire(64 << 20);
            grown.put(tag::TEXT, &vec![0xA5u8; size]).expect("grows");
            drop(grown);
        }
        sync_out(64 << 20, |out| {
            out.put(tag::TEXT, &vec![0x5Au8; CLASSES[0] + 1])
                .expect("grows");
        });
    }

    /// BUFQ-REST: after one warm-up round, a thread's crossings of classes 0, 1 and 2 take and return every block
    /// through its own magazines: no pop and no push on the process-wide queues (each one a CAS on a line every
    /// core shares). Class 3 (16 MiB) is never kept per thread. Run on a fresh thread so its magazines and its
    /// counters are this test's alone.
    #[test]
    fn steady_crossings_of_every_class_do_no_cas_on_the_shared_queues() {
        const ROUNDS: u64 = 32;
        let ops = std::thread::spawn(|| {
            one_round_of_every_class();
            let before = shared_ops();
            for _ in 0..ROUNDS {
                one_round_of_every_class();
            }
            let after = shared_ops();
            (after.0 - before.0, after.1 - before.1)
        })
        .join()
        .expect("the rounds ran");
        assert_eq!(
            ops,
            (0, 0),
            "pops and pushes on the shared queues for {ROUNDS} steady rounds of classes 0-2"
        );
    }

    /// HOT-3 B: busbar-ffi's `grow` takes its block from this thread's magazine and gives the outgrown one back
    /// to it: a block given back is the next one taken (no allocation), all zero; a size of no class is refused.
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

    /// BUFQ-REST (XRAY-ROUND2 H6): a thread gives back the blocks it holds and never uses. After a burst leaves
    /// 16 class-0 blocks in front of the queues, a thread that then needs one block at a time keeps at most one.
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
        // Each outgrown block went back to its own class queue, zeroed.
        for (class, &size) in CLASSES.iter().enumerate().take(3) {
            let reused = pool.take(size, 1 << 20);
            assert_eq!(reused.cap(), size);
            assert!(
                all_zero(&reused.buf),
                "class {class} block was zeroed before release"
            );
        }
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

        // Fill across class 2 (4 MiB), class 1 (4 MiB), and class 0 (2 MiB): total stays <= 8 MiB.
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
}
