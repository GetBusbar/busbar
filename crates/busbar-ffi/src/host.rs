// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's side of the boundary (feature `host`; IF §10.1, §10.4, §10.5, §10.7; UNSAFE-MIN §2.2).
//!
//! - `OutLease` and `grow`: the per-thread ACTIVE stack of out buffers. `grow` matches the top by the
//!   identity of the `&mut RawOut` it is handed and writes `ptr`/`cap` through that argument (A5).
//! - `Arena`: the append-only crypto arena behind `RawLent`.
//! - `Instance<K>` (built only from the INSTANCE record of an answer this crate made), `Session<K>`
//!   (holds `Arc<Instance<K>>`), `Chain<'i, K>` (borrows its instance, or is owned by the image for `open`,
//!   and keeps every argument and result buffer until its token retires).
//! - Every kind method crosses through the one `invoke(inst, slot, &Call, out)` (core 2.0). A live token
//!   reaches a call only through its `Session` (`&mut`, I6) or its `Chain`: a session method called
//!   plainly carries token 0 and the shim answers FAULT.
//!
//! `unsafe` here: the one `invoke` call block, the `describe`, `open`, `resume`, `cancel` and `close`
//! calls, and `Arena::lend`'s append.

use core::cell::{Cell, RefCell};
use core::ffi::c_void;
use core::marker::PhantomData;
use std::sync::Arc;

use zerocopy::{FromBytes, Immutable, KnownLayout};

use crate::header::Plugin;
use crate::image::Admitted;
use crate::raw::{Bytes, Ctx, Host, RawLent, RawOut, Status, TOKEN_SESSION, Token};
use crate::vt::{Call, Entry, Kind};

// Bounded fixed output loans (bd913873ef). Inline: busbar-ffi holds only the files its register pins.
#[cfg(all(test, not(loom)))]
mod fixed_loan_tests {
    use super::*;
    use crate::raw::{HostFns, Out};

    static HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );

    #[test]
    fn fixed_output_writes_the_lent_backing_without_growth_or_copy() {
        let mut backing = [0xa5; 24];
        let original = backing.as_ptr();
        let written = OutLease::with_fixed(&mut backing, |lease| {
            assert_eq!(lease.raw.cap(), 24);
            assert!(grow(lease.arm(), 24));
            assert!(!grow(lease.arm(), 25));
            assert!(!grow(lease.arm(), usize::MAX));
            assert!(Out::new(lease.arm(), &HOST).append(b"protected reply"));
            lease.with_answer(|bytes| {
                assert_eq!(bytes.as_ptr(), original);
                assert_eq!(bytes, b"protected reply");
            });
            assert!(!grow(lease.arm(), 24));
            assert_eq!(lease.raw.cap(), 24);
            lease.len()
        })
        .expect("a fixed entry");
        assert_eq!(&backing[..written], b"protected reply");
        // Core 3.0: the lent block is not pre-filled and nothing past the answer is written.
        assert!(backing[written..].iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn nested_fixed_output_cannot_grow_the_outer_entry() {
        let mut outer = [0; 16];
        let mut inner = [0; 16];
        OutLease::with_fixed(&mut outer, |a| {
            assert!(grow(a.arm(), 16));
            OutLease::with_fixed(&mut inner, |b| {
                assert!(!grow(a.arm(), 1));
                assert!(grow(b.arm(), 16));
                assert!(Out::new(b.arm(), &HOST).append(b"inner"));
            })
            .expect("nested entry");
            assert!(grow(a.arm(), 16));
            assert!(Out::new(a.arm(), &HOST).append(b"outer"));
        })
        .expect("outer entry");
        assert_eq!(&outer[..5], b"outer");
        assert_eq!(&inner[..5], b"inner");
    }

    #[test]
    fn fixed_output_unregisters_on_unwind_and_after_forgotten_replacement() {
        let before = ACTIVE.with_borrow(|stack| stack.len());
        let mut backing = [0; 16];
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            OutLease::with_fixed(&mut backing, |lease| {
                assert!(Out::new(lease.arm(), &HOST).append(b"partial"));
                panic!("plugin callback unwound");
            });
        }));
        assert!(unwind.is_err());
        assert_eq!(ACTIVE.with_borrow(|stack| stack.len()), before);
        OutLease::with_fixed(&mut backing, |lease| {
            let replacement = OutLease::new(Vec::new(), 0).expect("owned replacement");
            let forgotten = core::mem::replace(lease, replacement);
            core::mem::forget(forgotten);
        })
        .expect("fixed entry");
        assert_eq!(ACTIVE.with_borrow(|stack| stack.len()), before);
    }

    #[test]
    fn fixed_output_has_no_owned_buffer_to_extract() {
        let mut backing = [0; 16];
        OutLease::with_fixed(&mut backing, |lease| {
            let replacement = OutLease::new(Vec::new(), 0).expect("owned replacement");
            let fixed = core::mem::replace(lease, replacement);
            let (owned, written) = fixed.into_buf();
            assert!(owned.is_empty());
            assert_eq!(written, 0);
        })
        .expect("fixed entry");
    }

    #[test]
    fn fixed_output_depth_refuses_without_touching_the_lender() {
        let held: Vec<_> = (0..DEPTH)
            .map(|_| OutLease::new(Vec::new(), 0).expect("within depth"))
            .collect();
        let mut backing = [0xa5; 16];
        assert!(OutLease::with_fixed(&mut backing, |_| panic!("must not enter")).is_none());
        assert_eq!(backing, [0xa5; 16]);
        drop(held);
        assert!(OutLease::with_fixed(&mut backing, |_| ()).is_some());
    }
}

// HOT-3 B: what `grow` costs a large answer. Inline: busbar-ffi holds only the files its register pins.
#[cfg(all(test, not(loom)))]
mod grow_class_tests {
    use super::*;
    use crate::raw::{HostFns, Out};

    extern "C" fn grow_entry(_ctx: Ctx<'_>, raw: &mut RawOut, need: usize) -> bool {
        grow(raw, need)
    }

    static HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: Some(grow_entry),
            deployment: None,
            service: None,
        },
    );

    /// A 63 KiB answer written in 1 KiB records from a 4 KiB block grows once, into a 64 KiB block: the
    /// buffer store's class size, so the block goes back to its pool when the answer is read, never freed. One
    /// grow is one zeroed allocation, one copy of the written bytes and one wipe of the block it replaced; a
    /// doubling (4 -> 8 -> 16 -> 32 -> 64 KiB) paid that four times and freed the block it ended on.
    #[test]
    fn a_large_answer_grows_once_into_a_class_size_block() {
        const CHUNK: usize = 1 << 10;
        let before = grows_on_this_thread();
        let mut lease = OutLease::new(vec![0u8; 4 << 10], 64 << 20).expect("a lease");
        {
            let mut out = Out::new(lease.arm(), &HOST);
            for _ in 0..63 {
                assert!(out.append(&[0xA5u8; CHUNK]), "under max_out");
            }
        }
        assert_eq!(
            grows_on_this_thread() - before,
            1,
            "a 63 KiB answer from a 4 KiB block"
        );
        assert_eq!(lease.raw.cap(), 64 << 10, "the grown block is a class size");
        lease.with_answer(|bytes| {
            assert_eq!(bytes.len(), 63 * CHUNK);
            assert!(
                bytes.iter().all(|&byte| byte == 0xA5),
                "every byte survived the copy"
            );
        });
        let (buf, len) = lease.into_buf();
        assert_eq!((buf.len(), len), (64 << 10, 63 * CHUNK));
    }

    /// A grown block goes back to the pool, so it leaves the entry zeroed over its whole capacity past the stated
    /// length: a plugin that grew by 8 KiB, wrote anywhere in the block it was handed and stated 3 bytes hands
    /// back a block holding only those 3 (a pooled block is all zero whatever the plugin wrote).
    #[test]
    fn a_grown_block_leaves_zeroed_over_its_whole_capacity_past_the_answer() {
        let mut lease = OutLease::new(vec![0u8; 4 << 10], 64 << 20).expect("a lease");
        {
            let mut out = Out::new(lease.arm(), &HOST);
            assert!(out.room(8 << 10));
            assert!(out.append(b"abc"));
        }
        let serial = lease.serial;
        ACTIVE.with_borrow_mut(|stack| {
            let at = stack.index_of(serial).expect("the lease");
            let Some(Active {
                buf: ActiveBuffer::Owned(buf),
                ..
            }) = stack.entries[at].as_mut()
            else {
                panic!("an owned block");
            };
            // Raw writes past the stated length: inside what the grow granted, and past it to the capacity.
            buf[3..].fill(0xEE);
        });
        let (buf, len) = lease.into_buf();
        assert_eq!(len, 3);
        assert_eq!(&buf[..3], b"abc");
        assert!(
            buf[3..].iter().all(|&byte| byte == 0),
            "every byte past the answer is zero"
        );
    }

    std::thread_local! {
        /// This thread's takes from and gives to the test pool, and whether every block given back was zero.
        static POOLED: Cell<(u32, u32, bool)> = const { Cell::new((0, 0, true)) };
    }

    fn take(size: usize) -> Option<Vec<u8>> {
        let (taken, given, zero) = POOLED.get();
        POOLED.set((taken + 1, given, zero));
        Some(vec![0u8; size])
    }

    fn give(block: Vec<u8>) {
        let (taken, given, zero) = POOLED.get();
        POOLED.set((
            taken,
            given + 1,
            zero && block.iter().all(|&byte| byte == 0),
        ));
    }

    /// With a pool installed, a grow takes its block of the target class from it (no allocation of its own)
    /// and gives the block it outgrew back, wiped whole.
    #[test]
    fn a_grow_takes_its_block_from_the_pool_and_gives_the_old_one_back() {
        recycle_blocks(BlockRecycler { take, give });
        let (taken, given, _) = POOLED.get();
        let mut lease = OutLease::new(vec![0u8; 4 << 10], 64 << 20).expect("a lease");
        {
            let mut out = Out::new(lease.arm(), &HOST);
            assert!(out.append(&[0x11u8; 3 << 10]));
            assert!(out.append(&[0x22u8; 2 << 10]), "grows");
        }
        assert_eq!(lease.raw.cap(), 64 << 10);
        let now = POOLED.get();
        assert_eq!((now.0 - taken, now.1 - given), (1, 1), "one take, one give");
        assert!(now.2, "the block given back is all zero");
        drop(lease);
    }

    /// A grow is clamped to `max_out` even when the class above is larger, and refused past it.
    #[test]
    fn a_grow_never_passes_max_out() {
        let max_out = 10 << 10;
        let mut lease = OutLease::new(vec![0u8; 4 << 10], max_out).expect("a lease");
        assert!(grow(lease.arm(), 5 << 10));
        assert_eq!(lease.raw.cap(), max_out);
        assert!(!grow(lease.arm(), max_out + 1));
        assert_eq!(lease.raw.cap(), max_out);
    }

    /// A lent block larger than max_out (a pooled 1 MiB block under a 128 KiB bound) is writable only up to
    /// max_out: the lease's window is min(cap, max_out), so a write past it asks `grow`, which refuses it
    /// (refused, not truncated), and the block itself goes back whole.
    #[test]
    fn a_lent_block_larger_than_max_out_is_writable_only_to_max_out() {
        let max_out = 128 << 10;
        let mut lease = OutLease::new(vec![0u8; 1 << 20], max_out).expect("a lease");
        assert_eq!(lease.raw.cap(), max_out, "the window is max_out");
        {
            let mut out = Out::new(lease.arm(), &HOST);
            assert!(out.append(&vec![0xA5u8; 120 << 10]), "under max_out");
            assert!(
                !out.append(&vec![0xA5u8; 60 << 10]),
                "past max_out though the block holds 1 MiB"
            );
        }
        assert_eq!(lease.len(), 120 << 10, "the refused write wrote nothing");
        let (buf, len) = lease.into_buf();
        assert_eq!(
            (buf.len(), len),
            (1 << 20, 120 << 10),
            "the block goes back whole"
        );
    }
}

std::thread_local! {
    static TEARDOWN: Cell<bool> = const { Cell::new(false) };
}

/// True while a native cancel or close is executing, including implicit Drop and raw fallbacks.
/// An unavailable thread-local is denied; hosts must never inherit an enclosing open's authority.
pub fn teardown_active() -> bool {
    TEARDOWN.try_with(Cell::get).unwrap_or(true)
}

struct Teardown {
    previous: Option<bool>,
    _thread: PhantomData<std::rc::Rc<()>>,
}

impl Teardown {
    fn enter() -> Self {
        Self {
            previous: TEARDOWN.try_with(|active| active.replace(true)).ok(),
            _thread: PhantomData,
        }
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        if let Some(previous) = self.previous {
            let _ = TEARDOWN.try_with(|active| active.set(previous));
        }
    }
}

// ---- answers ----

/// A record head (IF §3): tag, reserved, body length; the body is padded to 8.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, KnownLayout)]
struct RecHead {
    tag: u16,
    _r: u16,
    len: u32,
}
const TAG_TOKEN: u16 = 0x0003;
const TAG_INSTANCE: u16 = 0x0009;

/// The records of an answer, as (tag, body), stopping at the first malformed one.
fn records(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    core::iter::from_fn(move || {
        let (head, rest) = RecHead::read_from_prefix(bytes).ok()?;
        let len = usize::try_from(head.len).ok()?;
        let body = rest.get(..len)?;
        let padded = len.checked_add(7)? & !7;
        bytes = rest.get(padded..).unwrap_or(&[]);
        Some((head.tag, body))
    })
}

fn u64_of(body: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(body.try_into().ok()?))
}

/// The leading TOKEN of a session opener's OK answer (bit 63 set).
fn leading_session(answer: &[u8]) -> Option<Token> {
    let (tag, body) = records(answer).next()?;
    let tok = u64_of(body)?;
    (tag == TAG_TOKEN && tok & TOKEN_SESSION != 0).then_some(tok)
}

/// The TOKEN of a NEED answer (a chain token: bit 63 clear, never 0).
fn chain_token(answer: &[u8]) -> Option<Token> {
    let (_, body) = records(answer).find(|(tag, _)| *tag == TAG_TOKEN)?;
    let tok = u64_of(body)?;
    (tok != 0 && tok & TOKEN_SESSION == 0).then_some(tok)
}

// ---- the out lease ----

/// Nested entries on one thread (the ACTIVE stack bound).
pub const DEPTH: usize = 16;

struct Active {
    serial: u64,
    identity: usize,
    max_out: usize,
    /// The furthest byte `grow` granted this entry (`len + need`), or `usize::MAX` once it handed the entry a new
    /// block (all of which the entry could write): what `OutLease::into_buf` wipes past the stated length, so a
    /// grown block leaves zeroed over its whole capacity past the answer (HOT-3 B: it goes back to the buffer store).
    exposed: usize,
    buf: ActiveBuffer,
}

enum ActiveBuffer {
    Owned(Vec<u8>),
    Fixed,
}

struct ActiveStack {
    entries: [Option<Active>; DEPTH],
    len: usize,
}

impl ActiveStack {
    const fn new() -> Self {
        Self {
            entries: [const { None }; DEPTH],
            len: 0,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn push(&mut self, active: Active) -> bool {
        let Some(entry) = self.entries.get_mut(self.len) else {
            return false;
        };
        *entry = Some(active);
        self.len += 1;
        true
    }

    fn last_mut(&mut self) -> Option<&mut Active> {
        self.entries.get_mut(self.len.checked_sub(1)?)?.as_mut()
    }

    /// Where `serial` sits: the top in every unnested entry, so it is looked at first.
    fn index_of(&self, serial: u64) -> Option<usize> {
        let top = self.len.checked_sub(1)?;
        if self.entries[top]
            .as_ref()
            .is_some_and(|entry| entry.serial == serial)
        {
            return Some(top);
        }
        self.entries[..top]
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|entry| entry.serial == serial))
    }

    fn get(&self, serial: u64) -> Option<&Active> {
        self.entries.get(self.index_of(serial)?)?.as_ref()
    }

    fn remove(&mut self, serial: u64) -> Option<Active> {
        let at = self.index_of(serial)?;
        let removed = self.entries[at].take()?;
        for index in at..self.len - 1 {
            self.entries[index] = self.entries[index + 1].take();
        }
        self.len -= 1;
        Some(removed)
    }
}

std::thread_local! {
    static ACTIVE: RefCell<ActiveStack> = const { RefCell::new(ActiveStack::new()) };
    static NEXT_LEASE: Cell<u64> = const { Cell::new(0) };
    /// Blocks `grow` allocated on this thread: each one a zeroed allocation, a copy of the written bytes and a
    /// wipe of the block it replaced (HOT-3 B).
    static GROWN: Cell<u64> = const { Cell::new(0) };
}

/// One entry's owned output or fixed borrowed backing. `!Send`: its ACTIVE registration is
/// thread-local. A borrowed lease cannot outlive the slice lent by [`Self::with_fixed`].
pub struct OutLease<'buf> {
    raw: RawOut,
    serial: u64,
    fixed: Option<&'buf mut [u8]>,
    _thread: PhantomData<*mut ()>,
}

impl OutLease<'static> {
    /// Lease `buf` (any content; it is zero-filled) for one entry, growing up to `max_out`. None: the
    /// ACTIVE stack is `DEPTH` deep.
    pub fn new(mut buf: Vec<u8>, max_out: usize) -> Option<Self> {
        buf.fill(0);
        Self::clean(buf, max_out)
    }

    /// Lease `buf` as it is, for a block whose every byte is already zero: one that was allocated zeroed and
    /// wiped, after each entry it was lent to, over every byte that entry wrote (busbar-plugin-sdk's pooled
    /// blocks; IF §10.1 and decision 60, O(bytes written)). Zeroing it again here would be the second wipe of
    /// the same bytes on every crossing. None: the ACTIVE stack is `DEPTH` deep.
    ///
    /// Custody, plainly. The host guarantees: every block starts all zero; after each entry it wipes, in one
    /// block, every byte the entry wrote as far as the length the entry stated (and every byte `grow` exposed)
    /// before the block is lent again; it reads only `[0, len)` of an answer; a block grown for a large answer is
    /// wiped over its whole capacity (past the answer at `into_buf`, the answer at release) before it is pooled;
    /// the block it outgrew is wiped whole at the grow. It relies on the plugin for one thing: writing only within the length it
    /// states. The SDK's `Out` can do nothing else (it appends, and zeroes what it cuts). A native plugin that
    /// writes through the raw pointer past its stated length leaves those bytes for the next entry lent the
    /// block on that thread; such a plugin shares the process's memory anyway, so a wipe of the whole block
    /// would not stop a hostile one (IF decision 60, confirmed 18 Nov 2026; C-LEND-CUSTODY is the gate).
    ///
    /// The window the entry may write is min(cap, max_out): a pooled block larger than `max_out` (a class above
    /// it) is lent with `cap = max_out`, so a write past `max_out` asks `grow`, which refuses it.
    pub fn clean(mut buf: Vec<u8>, max_out: usize) -> Option<Self> {
        let window = buf.len().min(max_out);
        let raw = RawOut::over(buf.get_mut(..window).unwrap_or(&mut []));
        let serial = NEXT_LEASE.get().checked_add(1)?;
        NEXT_LEASE.set(serial);
        let pushed = ACTIVE.with_borrow_mut(|stack| {
            if stack.len() >= DEPTH {
                return false;
            }
            stack.push(Active {
                serial,
                identity: 0,
                max_out,
                exposed: 0,
                buf: ActiveBuffer::Owned(buf),
            })
        });
        pushed.then_some(OutLease {
            raw,
            serial,
            fixed: None,
            _thread: PhantomData,
        })
    }

    /// Lend already charged, caller-owned backing to one synchronous entry. The ACTIVE stack
    /// stores metadata only: no allocation, copy, growth or pooled retention occurs here. A full
    /// stack refuses before touching `buf`. Output remains in `buf` when the closure returns;
    /// the caller's guarded owner is responsible for wiping/freeing it before retiring its charge.
    ///
    /// The higher-ranked closure cannot return a lease into the lender:
    /// ```compile_fail
    /// use busbar_ffi::host::OutLease;
    /// let mut bytes = [0; 32];
    /// let escaped = OutLease::with_fixed(&mut bytes, |lease| {
    ///     std::mem::replace(lease, OutLease::new(Vec::new(), 0).unwrap())
    /// });
    /// ```
    pub fn with_fixed<R>(
        buf: &mut [u8],
        call: impl for<'loan> FnOnce(&mut OutLease<'loan>) -> R,
    ) -> Option<R> {
        let serial = NEXT_LEASE.get().checked_add(1)?;
        let pushed = ACTIVE.with_borrow_mut(|stack| {
            stack.push(Active {
                serial,
                identity: 0,
                max_out: buf.len(),
                exposed: 0,
                buf: ActiveBuffer::Fixed,
            })
        });
        if !pushed {
            return None;
        }
        NEXT_LEASE.set(serial);
        // This guard also removes the registration if the closure replaces and forgets its
        // lease. The fixed ACTIVE entry contains no pointer into the lender.
        let _registration = FixedRegistration(serial);
        // Core 3.0: the caller's answer block is not pre-filled. The plugin writes `[0, len)` and the
        // host reads only that.
        // The channel points through the reference the lease keeps, taken after `buf` is stored:
        // moving `buf` into the lease retags it, which would invalidate a pointer taken from it
        // before the move (Miri, stacked borrows: the plugin's first append wrote through a dead tag).
        let mut lease = OutLease {
            raw: RawOut::over(&mut []),
            serial,
            fixed: Some(buf),
            _thread: PhantomData,
        };
        if let Some(fixed) = lease.fixed.as_deref_mut() {
            lease.raw.repoint(fixed);
        }
        Some(call(&mut lease))
    }
}

struct FixedRegistration(u64);

impl Drop for FixedRegistration {
    fn drop(&mut self) {
        let _ = take_lease(self.0);
    }
}

impl OutLease<'_> {
    /// Bytes the plugin wrote.
    pub fn len(&self) -> usize {
        self.raw.len()
    }
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// The channel for one entry, with its identity recorded on the stack (it cannot move while the
    /// entry runs: the call borrows it).
    fn arm(&mut self) -> &mut RawOut {
        let identity = self.raw.identity();
        let serial = self.serial;
        ACTIVE.with_borrow_mut(|stack| {
            if let Some(top) = stack.last_mut()
                && top.serial == serial
            {
                top.identity = identity;
            }
        });
        &mut self.raw
    }

    /// Read the answer, `[0, len)`.
    pub fn with_answer<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        let len = self.raw.len();
        if let Some(buf) = &self.fixed {
            return f(buf.get(..len).unwrap_or(&[]));
        }
        ACTIVE.with_borrow(|stack| {
            let answer = stack
                .get(self.serial)
                .and_then(|active| match &active.buf {
                    ActiveBuffer::Owned(buf) => buf.get(..len),
                    ActiveBuffer::Fixed => None,
                })
                .unwrap_or(&[]);
            f(answer)
        })
    }

    /// Give an owned buffer back to the buffer store (which zeroes it); `[0, len)` is the answer.
    /// A fixed loan never transfers its caller's backing: it returns an empty buffer and zero.
    pub fn into_buf(self) -> (Vec<u8>, usize) {
        let len = self.raw.len();
        let (buf, len) = match take_lease(self.serial) {
            Some(Active {
                buf: ActiveBuffer::Owned(mut buf),
                exposed,
                ..
            }) => {
                // What `grow` exposed past the stated length (a grown block: all of it) is zeroed before the block
                // leaves; the store wipes `[0, len)`, so a grown block is pooled all zero whatever the plugin wrote.
                let end = exposed.min(buf.len());
                if let Some(tail) = buf.get_mut(len..end) {
                    tail.fill(0);
                    core::hint::black_box(&*tail);
                }
                (buf, len)
            }
            Some(Active {
                buf: ActiveBuffer::Fixed,
                ..
            })
            | None => (Vec::new(), 0),
        };
        core::mem::forget(self);
        (buf, len)
    }
}

fn take_lease(serial: u64) -> Option<Active> {
    ACTIVE
        .try_with(|stack| {
            let mut stack = stack.borrow_mut();
            stack.remove(serial)
        })
        .ok()
        .flatten()
}

impl Drop for OutLease<'_> {
    fn drop(&mut self) {
        if let Some(Active {
            buf: ActiveBuffer::Owned(mut buf),
            ..
        }) = take_lease(self.serial)
        {
            buf.fill(0);
            core::hint::black_box(&buf);
        }
    }
}

/// A host table with no entries: the writer [`answer`] uses can never grow its block.
static NO_GROW: Host = Host::new(
    0,
    crate::raw::HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

/// The host side of a host service (core 2.0, `HostFns::service`): append `bytes` to the answer block
/// the plugin handed. False, with nothing written, when the block has no room for all of `bytes`: a
/// service answer is never grown, because the block is the plugin's own storage and not a buffer of
/// this host's. No allocation, and `bytes` is copied exactly once, into the block.
pub fn answer(raw: &mut RawOut, bytes: &[u8]) -> bool {
    crate::raw::Out::new(raw, &NO_GROW).append(bytes)
}

/// The host side of `Host::grow`: grow this thread's ACTIVE buffer by `need` (I10, §10.1). False if
/// there is no ACTIVE buffer, if `raw` is not the top one, if `len + need` overflows or passes max_out.
/// The old block is zeroed before release (I11), and `ptr`/`cap` are written through `raw`. The new block is the
/// smallest buffer-store class that holds `len + need` (HOT-3 B), taken from the installed [`BlockRecycler`] (no
/// allocation in steady state), and the outgrown block, wiped whole, is given back to it. A grown block leaves the
/// entry wiped over its whole capacity past the answer (`into_buf`), so the buffer store never holds a plugin's byte.
pub fn grow(raw: &mut RawOut, need: usize) -> bool {
    ACTIVE.with_borrow_mut(|stack| {
        let Some(top) = stack.last_mut() else {
            return false;
        };
        if top.identity != raw.identity() {
            return false;
        }
        let len = raw.len();
        let Some(want) = len.checked_add(need) else {
            return false;
        };
        if want > top.max_out {
            return false;
        }
        let ActiveBuffer::Owned(buf) = &mut top.buf else {
            // The lender's pointer and capacity stay unchanged for the complete entry.
            return true;
        };
        top.exposed = top.exposed.max(want);
        if want <= buf.len() {
            return true;
        }
        let recycler = RECYCLER.get();
        let mut next = grown_block(recycler, want, buf.len(), top.max_out);
        GROWN.set(GROWN.get().wrapping_add(1));
        top.exposed = if next.len() <= POOLED_MAX {
            usize::MAX
        } else {
            want
        };
        if let (Some(dst), Some(src)) = (next.get_mut(..len), buf.get(..len)) {
            dst.copy_from_slice(src);
        }
        buf.fill(0);
        core::hint::black_box(&*buf);
        raw.repoint(&mut next);
        let outgrown = core::mem::replace(buf, next);
        if let Some(recycler) = recycler {
            (recycler.give)(outgrown);
        }
        true
    })
}

/// The buffer store's class sizes (busbar-plugin-sdk `out_bufs::CLASSES`, IF §10.1: 4 KiB, 64 KiB, 1 MiB, 16 MiB),
/// the sizes [`grow`] grows to. busbar-plugin-sdk pins its own classes equal to these in a test.
pub const CLASSES: [usize; 4] = [4 << 10, 64 << 10, 1 << 20, 16 << 20];

/// Largest class retained by the host buffer store (1 MiB). Larger blocks are never pooled, so `grow`
/// sizes them via next-power-of-two instead of jumping straight to 16 MiB and only tail-wipes `[len, exposed)`.
const POOLED_MAX: usize = CLASSES[2];

/// The block [`grow`] moves into: the recycler's block of the smallest pooled class that holds `want` when
/// the recycler is installed and that class is within `max_out`; else its own zeroed allocation of [`grown_cap`],
/// clamped to `max_out` (no recycler, past 1 MiB, or a `max_out` below the class).
fn grown_block(
    recycler: Option<&BlockRecycler>,
    want: usize,
    had: usize,
    max_out: usize,
) -> Vec<u8> {
    let class = CLASSES[..3]
        .iter()
        .copied()
        .find(|&class| class >= want && class <= max_out);
    if let (Some(recycler), Some(class)) = (recycler, class)
        && let Some(block) = (recycler.take)(class).filter(|block| block.len() == class)
    {
        return block;
    }
    vec![0u8; grown_cap(want, had).min(max_out)]
}

/// The block `grow` makes for `want` bytes out of one of `had`: the smallest pooled class (`<= 1 MiB`)
/// that holds `want`; past 1 MiB, next power of two (at least `2 * had`), avoiding a 16 MiB jump and
/// multi-megabyte untouched-page faults for 1–8 MiB answers.
fn grown_cap(want: usize, had: usize) -> usize {
    CLASSES[..3]
        .iter()
        .copied()
        .find(|&class| class >= want)
        .unwrap_or_else(|| {
            want.checked_next_power_of_two()
                .unwrap_or(want)
                .max(had.saturating_mul(2))
        })
}

/// Where [`grow`] takes the block it grows into and gives the one it outgrew: the host's buffer store
/// (busbar-plugin-sdk installs its queues once). `take(size)` answers an all-zero block of exactly `size` bytes, one
/// of [`CLASSES`] (None: grow allocates its own); `give` takes back a block `grow` has zeroed whole.
#[derive(Clone, Copy)]
pub struct BlockRecycler {
    pub take: fn(usize) -> Option<Vec<u8>>,
    pub give: fn(Vec<u8>),
}

static RECYCLER: std::sync::OnceLock<BlockRecycler> = std::sync::OnceLock::new();

/// Installs the process's one [`BlockRecycler`]; the first call wins, later ones are ignored.
pub fn recycle_blocks(recycler: BlockRecycler) {
    let _ = RECYCLER.set(recycler);
}

/// How many blocks [`grow`] allocated on this thread so far (a local counter: the steady-state checks read it
/// before and after a run on one thread; HOT-3 B).
pub fn grows_on_this_thread() -> u64 {
    GROWN.get()
}

// ---- the crypto arena ----

/// One thread's append-only crypto arena (r4 H3): allocated once at its cap, never grown; every output
/// of one outermost entry gets fresh space after the previous ones.
pub struct Arena {
    store: Vec<u8>,
    len: usize,
}

impl Arena {
    pub fn new(cap: usize) -> Arena {
        Arena {
            store: vec![0u8; cap],
            len: 0,
        }
    }

    /// Append `src` and lend it for `'e`. None: it does not fit after this entry's earlier outputs
    /// (LIMIT); nothing is written then and the earlier outputs stay intact.
    pub fn lend<'e>(&mut self, ctx: Ctx<'e>, src: &[u8]) -> Option<RawLent<'e>> {
        let end = self.len.checked_add(src.len())?;
        if end > self.store.len() {
            return None;
        }
        if src.is_empty() {
            return Some(RawLent::EMPTY);
        }
        let at = self.store.as_mut_ptr().wrapping_add(self.len);
        // SAFETY: `[len, end)` lies inside the store (checked above) and was never lent in this entry
        // (append-only), so no reference into it exists; `as_mut_ptr` keeps earlier lent pointers valid
        // (it materialises no reference); `src` is the host's own output, a separate allocation.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), at, src.len()) };
        self.len = end;
        Some(RawLent::lent(at.cast_const(), src.len(), ctx))
    }

    /// At the outermost entry's exit: the bytes lent in this entry, for the guard to zero, and reset.
    pub fn drain(&mut self) -> &mut [u8] {
        let len = core::mem::take(&mut self.len);
        self.store.get_mut(..len).unwrap_or(&mut [])
    }
}

// ---- instances ----

/// How the host runs the cancel a dropped [`Session`] makes (IF §10.4): `scope(owner, cancel)` calls `cancel`
/// exactly once, inside the host's entry scope for `owner` (its owner slot and watchdog word, as a chain's
/// cancel runs), and handles the status it answers (FAULT or an unknown status is the instance's fault).
/// This crate knows no owner, watchdog or fault sink, so the host hands them in once per instance
/// ([`Instance::with_cancel_scope`]); an instance without one cancels plainly and drops the status.
pub type CancelScope = fn(owner: u32, cancel: &mut dyn FnMut() -> Status);

/// A live plugin instance (IF §10.4). Built only from the INSTANCE record of an `open` answer this crate
/// made; calls take `&self`, and `Drop` is the only `close`, so a close never overlaps a call.
pub struct Instance<K: Kind> {
    inst: usize,
    host: &'static Host,
    image: Admitted,
    /// The owner and scope every session of this instance cancels under (see [`CancelScope`]).
    cancel_scope: Option<(u32, CancelScope)>,
    _k: PhantomData<fn() -> K>,
}

/// The one crossing toward a plugin's kind table: entry `slot` of `inst`'s image, with `call`.
fn invoke<K: Kind>(inst: &Instance<K>, slot: usize, call: &Call<'_>, out: &mut RawOut) -> Status {
    let Some(entry) = inst.image.entry(slot) else {
        return Status::FAULT;
    };
    cross(inst, entry, call, out)
}

/// The one crossing into an instance-taking entry of `inst`'s own image: a kind table entry ([`invoke`]) or one
/// of the generic lifecycle header entries (`health`, `drain`; rc.2 HANDSHAKE), which are the image's plain shim.
fn cross<K: Kind>(inst: &Instance<K>, entry: Entry, call: &Call<'_>, out: &mut RawOut) -> Status {
    // SAFETY: `entry` comes from `inst`'s own image (its kind table, or its header's health or drain entry,
    // which is the image's plain shim taking the instance the same way), so it is a shim of the image whose
    // INSTANCE `inst` holds; that instance is alive (borrowed here, and `close` runs only in
    // `Instance::drop`); `call` and `out` are borrowed for the call. A live session or chain token reaches a
    // call only through `Session` or `Chain` (`Call::on` is private), each under its own `&mut` (I6); the
    // callers of an async start keep every blob in the chain's `ChainBufs` (`Instance::start` checks it). A
    // blob the call marks a pair list is that list itself: `Call::pairs_at` is the only marker and checks it.
    unsafe { entry(inst.ptr(), inst.host, call, out) }
}

/// `cancel(inst, tok)` through the image's header.
fn cancel_raw(header: &Plugin, inst: *const c_void, tok: Token) -> Status {
    let _teardown = Teardown::enter();
    match header.entries().3 {
        // SAFETY: `cancel` is the image's own header entry; `inst` is null (the image's open slab) or the
        // image's live instance; the token belongs to the one `Chain` cancelling itself or the `Session`
        // being dropped, so no other entry for it can run (I6). Unknown or stale tokens are a no-op.
        Some(f) => unsafe { f(inst, tok) },
        None => Status::FAULT,
    }
}

impl<K: Kind> Instance<K> {
    fn ptr(&self) -> *const c_void {
        core::ptr::with_exposed_provenance(self.inst)
    }

    fn from_answer(image: Admitted, host: &'static Host, answer: &[u8]) -> Option<Instance<K>> {
        if !image.is::<K>() {
            return None;
        }
        let (_, body) = records(answer).find(|(tag, _)| *tag == TAG_INSTANCE)?;
        let inst = usize::try_from(u64_of(body)?).ok()?;
        (inst != 0).then_some(Instance {
            inst,
            host,
            image,
            cancel_scope: None,
            _k: PhantomData,
        })
    }

    /// The owner and scope every session of this instance cancels under when its handle is dropped (see
    /// [`CancelScope`]). The host sets it once, when it takes the instance from the `open` answer, before any
    /// session exists.
    #[must_use]
    pub fn with_cancel_scope(mut self, owner: u32, scope: CancelScope) -> Self {
        self.cancel_scope = Some((owner, scope));
        self
    }

    /// The image this instance runs in.
    pub fn image(&self) -> Admitted {
        self.image
    }

    /// How many table entries the image has: a method whose slot is at or past this does not exist in
    /// the image (it was built for an earlier second number) and a call on it is FAULT.
    pub fn entries(&self) -> usize {
        self.image.entries()
    }

    /// A plain call of table entry `slot`. A session method called this way answers FAULT (the call
    /// carries no token).
    pub fn call(&self, slot: usize, call: &Call<'_>, lease: &mut OutLease) -> Status {
        invoke(self, slot, call, lease.arm())
    }

    /// The generic lifecycle's health (rc.2 HANDSHAKE), the same entry for every kind: an empty call, whose
    /// answer is exactly one HEALTH record (busbar-plugin-sdk's `generic::decode_health` reads it).
    pub fn health(&self, lease: &mut OutLease) -> Status {
        match self.image.header().lifecycle().0 {
            Some(entry) => cross(self, entry, &Call::EMPTY, lease.arm()),
            None => Status::FAULT,
        }
    }

    /// The generic lifecycle's drain (rc.2 HANDSHAKE): head = the DrainHead, `deadline_ms` little-endian. The
    /// plugin stops starting new work of its own and answers OK with no records; `close` (Drop) follows.
    pub fn drain(&self, deadline_ms: u64, lease: &mut OutLease) -> Status {
        let head = deadline_ms.to_le_bytes();
        let call = Call::new(0, &head, &[], &[]);
        match self.image.header().lifecycle().1 {
            Some(entry) => cross(self, entry, &call, lease.arm()),
            None => Status::FAULT,
        }
    }

    /// A session opener: the session its answer names, if the call was OK with a leading session TOKEN
    /// (OK without one is FAULT `MissingToken`).
    pub fn open_session(
        self: &Arc<Self>,
        slot: usize,
        call: &Call<'_>,
        lease: &mut OutLease,
    ) -> (Status, Option<Session<K>>) {
        let status = invoke(self, slot, call, lease.arm());
        if status != Status::OK {
            return (status, None);
        }
        match lease.with_answer(leading_session) {
            Some(tok) => (
                status,
                Some(Session {
                    inst: Arc::clone(self),
                    tok,
                    _ns: PhantomData,
                }),
            ),
            None => (Status::FAULT, None),
        }
    }

    /// An async start of table entry `slot`. `pack` builds the call (its blobs from `bufs`, which the
    /// chain then keeps) and hands it to the crossing it is given, once. A blob that does not lie in
    /// `bufs` is refused before the crossing (FAULT): the chain would read it after this call returned.
    pub fn start<'i>(
        &'i self,
        slot: usize,
        bufs: ChainBufs,
        pack: impl FnOnce(&ChainBufs, &mut dyn FnMut(&Call<'_>) -> Status) -> Status,
        lease: &mut OutLease,
    ) -> Started<'i, K> {
        let status = {
            let raw = lease.arm();
            let mut crossed = false;
            pack(&bufs, &mut |call: &Call<'_>| {
                if core::mem::replace(&mut crossed, true)
                    || !call.blobs().iter().all(|blob| bufs.holds(*blob))
                {
                    return Status::FAULT;
                }
                invoke(self, slot, call, &mut *raw)
            })
        };
        if status != Status::NEED {
            return Started::Done(status);
        }
        match lease.with_answer(chain_token) {
            Some(tok) => Started::Need(Chain {
                owner: Owner::Instance(self),
                tok,
                bufs,
            }),
            None => Started::Done(Status::FAULT),
        }
    }
}

impl<K: Kind> Drop for Instance<K> {
    fn drop(&mut self) {
        let _teardown = Teardown::enter();
        if let Some(close) = self.image.header().entries().4 {
            // SAFETY: `close` is the image's own header entry and `inst` its live INSTANCE address. This is
            // the last use: every `Session` holds an `Arc` of this instance and every `Chain` borrows it, so
            // none is left, and no other entry for the instance can run.
            let _ = unsafe { close(self.ptr()) };
        }
    }
}

// ---- sessions ----

/// A live session (IF §10.4 `SessionHandle`): `Send`, `!Sync`, `!Clone`; methods take `&mut self`, so one
/// entry per token runs at a time (I6); `Drop` cancels it.
pub struct Session<K: Kind> {
    inst: Arc<Instance<K>>,
    tok: Token,
    _ns: PhantomData<Cell<()>>,
}

impl<K: Kind> Session<K> {
    pub fn token(&self) -> Token {
        self.tok
    }
    /// A call of table entry `slot` on this session: the call crosses with this session's token.
    pub fn call(&mut self, slot: usize, call: &Call<'_>, lease: &mut OutLease) -> Status {
        invoke(&self.inst, slot, &call.on(self.tok), lease.arm())
    }
    /// The consuming method: the plugin removes the session whatever it answers.
    pub fn end(mut self, slot: usize, call: &Call<'_>, lease: &mut OutLease) -> Status {
        if self.inst.image.entry(slot).is_none() {
            return Status::FAULT;
        }
        let status = invoke(&self.inst, slot, &call.on(self.tok), lease.arm());
        self.tok = 0;
        status
    }
}

impl<K: Kind> Drop for Session<K> {
    /// Cancels the session (unless `end` consumed it) inside the host's [`CancelScope`] for its instance, so
    /// the plugin's `cancel` runs as its owner and watched, and a FAULT it answers (a panicking session
    /// `Drop`) reaches the host's fault sink instead of being dropped here.
    fn drop(&mut self) {
        let tok = core::mem::replace(&mut self.tok, 0);
        if tok == 0 {
            return;
        }
        let (header, inst) = (self.inst.image.header(), self.inst.ptr());
        let mut cancel = || cancel_raw(header, inst, tok);
        match self.inst.cancel_scope {
            Some((owner, scope)) => scope(owner, &mut cancel),
            None => {
                let _ = cancel();
            }
        }
    }
}

// ---- chains ----

/// Every argument and result buffer of one chain, kept until its token retires (the plugin's
/// `ChainBytes` point into them). Buffers are only appended, never touched again. The first buffer
/// (an async entry's one request) is held inline, so a chain that never NEEDs allocates no list; it may be
/// a block the host lends (`lend_block`), whose first `first_len` bytes are the argument and which goes back
/// to the host, zeroed, when the chain is done.
#[derive(Default)]
pub struct ChainBufs {
    first: Option<Vec<u8>>,
    /// The argument's bytes in `first`; the rest of a lent block is the lender's and all zero.
    first_len: usize,
    /// Where a lent `first` goes after it is zeroed; None: it is freed.
    give_back: Option<fn(Vec<u8>)>,
    rest: Vec<Vec<u8>>,
}

impl Drop for ChainBufs {
    /// I11: an argument buffer can hold a credential (the host copies its request in), so each is zeroed before
    /// it is freed or given back, the way the pooled buffers are.
    fn drop(&mut self) {
        self.zero();
        if let (Some(block), Some(give_back)) = (self.first.take(), self.give_back) {
            give_back(block);
        }
    }
}

impl ChainBufs {
    /// Zero every kept argument and result in place, lengths unchanged (I11; IF §6.1). `Drop` runs it before
    /// the buffers are freed or given back; `black_box` keeps the stores from being elided as dead.
    fn zero(&mut self) {
        if let Some(first) = &mut self.first
            && let Some(argument) = first.get_mut(..self.first_len)
        {
            argument.fill(0);
            core::hint::black_box(&*argument);
        }
        for buf in &mut self.rest {
            buf.fill(0);
            core::hint::black_box(&*buf);
        }
    }

    pub fn new() -> Self {
        ChainBufs {
            first: None,
            first_len: 0,
            give_back: None,
            rest: Vec::new(),
        }
    }
    /// Keep `buf` for the chain; returns its index for `get`.
    pub fn push(&mut self, buf: Vec<u8>) -> usize {
        if self.first.is_none() {
            self.first_len = buf.len();
            self.first = Some(buf);
            return 0;
        }
        self.rest.push(buf);
        self.rest.len()
    }
    /// Keep the host's `block` for the chain with its first `len` bytes as the argument (the rest must be all
    /// zero); when the chain is done those bytes are zeroed and the block handed to `give_back`, not freed.
    /// Returns its index for `get`. A chain that already holds a first buffer keeps a copy of the argument
    /// instead, and the block goes back at once.
    pub fn lend_block(&mut self, mut block: Vec<u8>, len: usize, give_back: fn(Vec<u8>)) -> usize {
        let len = len.min(block.len());
        if self.first.is_some() {
            let at = self.push(block.get(..len).unwrap_or_default().to_vec());
            if let Some(argument) = block.get_mut(..len) {
                argument.fill(0);
                core::hint::black_box(&*argument);
            }
            give_back(block);
            return at;
        }
        self.first_len = len;
        self.first = Some(block);
        self.give_back = Some(give_back);
        0
    }
    /// Whether `bytes` lies wholly inside one kept buffer (an empty value always does): what an async
    /// start's blobs must satisfy, because the chain reads them after the start returned.
    pub fn holds(&self, bytes: Bytes<'_>) -> bool {
        let (at, len) = bytes.span();
        if len == 0 {
            return true;
        }
        let Some(end) = at.checked_add(len) else {
            return false;
        };
        let inside = |buf: &[u8]| {
            let start = buf.as_ptr().addr();
            at >= start && end <= start.saturating_add(buf.len())
        };
        self.first
            .as_deref()
            .and_then(|first| first.get(..self.first_len))
            .is_some_and(inside)
            || self.rest.iter().any(|buf| inside(buf))
    }
    /// Buffer `index` (empty if there is none).
    pub fn get(&self, index: usize) -> Bytes<'_> {
        let kept = match index.checked_sub(1) {
            None => self
                .first
                .as_deref()
                .and_then(|first| first.get(..self.first_len)),
            Some(at) => self.rest.get(at).map(Vec::as_slice),
        };
        Bytes::new(kept.unwrap_or_default())
    }
}

enum Owner<'i, K: Kind> {
    Instance(&'i Instance<K>),
    Image {
        image: Admitted,
        host: &'static Host,
    },
}

/// A parked chain (IF §10.5 `ChainGuard`): resumed only here (`&mut self`, I6); `Drop` cancels it unless
/// it retired. An `open` chain is owned by the image (`inst` null) and yields the instance.
pub struct Chain<'i, K: Kind> {
    owner: Owner<'i, K>,
    tok: Token,
    bufs: ChainBufs,
}

/// What an async start came to.
pub enum Started<'i, K: Kind> {
    Done(Status),
    Need(Chain<'i, K>),
}

/// What a resume came to: NEED again, or the final status (and, for an `open` chain answering OK, the
/// instance its INSTANCE record names).
pub enum Resumed<K: Kind> {
    Need,
    Done(Status, Option<Instance<K>>),
}

/// What `Admitted::open` came to.
pub enum OpenAnswer<K: Kind> {
    Done(Status, Option<Instance<K>>),
    Chain(Chain<'static, K>),
}

impl<K: Kind> Chain<'_, K> {
    fn parts(&self) -> (&'static Plugin, *const c_void, &'static Host) {
        match &self.owner {
            Owner::Instance(i) => (i.image.header(), i.ptr(), i.host),
            Owner::Image { image, host } => (image.header(), core::ptr::null(), *host),
        }
    }

    /// Resume with `results` (the answers to its NEEDs), which the chain keeps.
    pub fn resume(&mut self, results: Vec<u8>, lease: &mut OutLease) -> Resumed<K> {
        let (header, inst, host) = self.parts();
        let Some(resume) = header.entries().2 else {
            self.tok = 0;
            return Resumed::Done(Status::FAULT, None);
        };
        if self.tok == 0 {
            return Resumed::Done(Status::FAULT, None);
        }
        let at = self.bufs.push(results);
        let blobs = [self.bufs.get(at)];
        let call = Call::new(0, &[], &[], &blobs).on(self.tok);
        // SAFETY: `resume` is the image's own header entry; `inst` is null for an image-owned `open` chain
        // or the live instance this chain borrows; the token is this chain's, resumed only here under
        // `&mut self` (I6); blob 0 (the results) stays in `bufs` until the token retires.
        let status = unsafe { resume(inst, host, &call, lease.arm()) };
        if status == Status::NEED {
            return Resumed::Need;
        }
        self.tok = 0;
        let instance = match &self.owner {
            Owner::Image { image, host } if status == Status::OK => {
                lease.with_answer(|answer| Instance::from_answer(*image, host, answer))
            }
            _ => None,
        };
        Resumed::Done(status, instance)
    }

    pub fn token(&self) -> Token {
        self.tok
    }

    /// Cancel this parked chain, retaining its owner and borrowed buffers until the entry returns.
    /// The token is retired before entry, so the following Drop cannot cancel it a second time.
    /// Hosts with caller attribution and fault reporting run this inside their cancellation scope.
    pub fn cancel(mut self) -> Status {
        self.cancel_once()
    }

    fn cancel_once(&mut self) -> Status {
        let token = core::mem::replace(&mut self.tok, 0);
        if token == 0 {
            return Status::OK;
        }
        let (header, inst, _) = self.parts();
        cancel_raw(header, inst, token)
    }
}

impl<K: Kind> Drop for Chain<'_, K> {
    fn drop(&mut self) {
        let _ = self.cancel_once();
    }
}

impl Admitted {
    /// Cold: the image's describe items.
    pub fn describe(&self, host: &'static Host, lease: &mut OutLease) -> Status {
        describe_header(self.header(), host, lease)
    }

    /// Open an instance of kind `K` with `config` (kept for the open chain) and `flags`.
    pub fn open<K: Kind>(
        &self,
        host: &'static Host,
        config: Vec<u8>,
        flags: u32,
        lease: &mut OutLease,
    ) -> OpenAnswer<K> {
        let Some(open) = self.header().entries().1 else {
            return OpenAnswer::Done(Status::FAULT, None);
        };
        let mut bufs = ChainBufs::new();
        let at = bufs.push(config);
        let head = flags.to_le_bytes();
        let blobs = [bufs.get(at)];
        let call = Call::new(0, &head, &[], &blobs);
        // SAFETY: `open` is the image's own header entry; it takes no instance (null); head = the flags
        // and blob 0 = the config, which stays in `bufs`, kept by the open chain below until its token
        // retires (or dropped after the call when no chain was parked).
        let status = unsafe { open(core::ptr::null(), host, &call, lease.arm()) };
        if status == Status::NEED {
            return match lease.with_answer(chain_token) {
                Some(tok) => OpenAnswer::Chain(Chain {
                    owner: Owner::Image { image: *self, host },
                    tok,
                    bufs,
                }),
                None => OpenAnswer::Done(Status::FAULT, None),
            };
        }
        let instance = if status == Status::OK {
            lease.with_answer(|answer| Instance::from_answer(*self, host, answer))
        } else {
            None
        };
        OpenAnswer::Done(status, instance)
    }
}

/// The describe crossing over a checked header, admitted or still only opened by the loader (DES-443 r3 §3.2):
/// one body for both.
pub fn describe_header(header: &Plugin, host: &'static Host, lease: &mut OutLease) -> Status {
    match header.entries().0 {
        // SAFETY: `describe` is the image's own header entry (the image is mapped: the header is
        // borrowed from it); it takes no instance (null) and reads no field of the call; the call and the
        // answer block are borrowed for the call.
        Some(describe) => unsafe { describe(core::ptr::null(), host, &Call::EMPTY, lease.arm()) },
        None => Status::FAULT,
    }
}

/// The five kind shims through this module's safe API, over one fixture image whose table has one entry of
/// each role (core 2.0). It replaces the per-arity slot cases: a session method reaches its session only
/// through `Session`, a chain only through `Chain`, and the shape grows by prefix (the growth cases).
#[cfg(all(test, not(loom)))]
mod call_tests {
    use super::*;
    use core::task::Poll;
    use std::sync::Arc;

    use crate::header::{LinkedPlugin, STAMP_KIND_AT, STAMP_SIZE, StampBytes, plugin};
    use crate::raw::{ChainBytes, HostFns, KindCode, Out, Str};
    use crate::shim::{self, ChainFut, Image, Opening, Step};
    use crate::slots::{ChainBox, ChainRef, Inst, Slots, unpack};
    use crate::vt::{Args, ChainArgs, Table, kind};

    const PLAIN: usize = 0;
    const OPENS: usize = 1;
    const ON: usize = 2;
    const ENDS: usize = 3;
    const STARTS: usize = 4;
    /// A fixture answer record: one u64.
    const TAG_ECHO: u16 = 0x0100;

    pub struct Fx;

    std::thread_local! {
        /// Sessions of this thread's fixture instances dropped (by `end`, `cancel` or close).
        static SESSION_DROPS: Cell<u32> = const { Cell::new(0) };
        /// Chain futures of this thread's fixture instances dropped (finished, cancelled or closed).
        static CHAIN_DROPS: Cell<u32> = const { Cell::new(0) };
    }

    /// A fixture session: its running sum; its drop is counted.
    pub struct Live(u64);
    impl Drop for Live {
        fn drop(&mut self) {
            SESSION_DROPS.set(SESSION_DROPS.get() + 1);
        }
    }

    /// Held by every fixture chain future; its drop is counted.
    struct ChainDrop;
    impl Drop for ChainDrop {
        fn drop(&mut self) {
            CHAIN_DROPS.set(CHAIN_DROPS.get() + 1);
        }
    }
    static GLOBAL: Slots<ChainBox<u64, ()>> = Slots::new();
    static HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );

    fn put(out: &mut Out<'_>, tag: u16, value: u64) -> bool {
        let mut bytes = [0u8; 16];
        bytes[..2].copy_from_slice(&tag.to_ne_bytes());
        bytes[4..8].copy_from_slice(&8u32.to_ne_bytes());
        bytes[8..].copy_from_slice(&value.to_le_bytes());
        out.append(&bytes)
    }

    /// The first `u32` of a head.
    fn first(args: &Args<'_>) -> Option<u32> {
        Some(u32::from_le_bytes(args.head().get(..4)?.try_into().ok()?))
    }

    impl Image for Fx {
        type Plugin = u64;
        type Session = Live;
        type Reply = u64;
        type Inbox = ();
        fn global() -> &'static Slots<ChainBox<u64, ()>> {
            &GLOBAL
        }
        fn describe(_h: &'static Host, _out: &mut Out<'_>) -> Status {
            Status::OK
        }
        fn open(
            _h: &'static Host,
            _config: Bytes<'_>,
            _chained: ChainBytes,
            _flags: u32,
            out: &mut Out<'_>,
        ) -> Opening<u64, ()> {
            let address = Box::new(Inst::<u64, Live, u64, ()>::new(1000)).into_instance();
            assert!(put(out, TAG_INSTANCE, address));
            Opening::Done(Status::OK)
        }
        fn poll(
            mut chain: ChainRef<'_, u64, ()>,
            _results: Option<ChainBytes>,
            out: &mut Out<'_>,
        ) -> Step {
            match chain.poll() {
                Poll::Ready(value) => {
                    assert!(put(out, TAG_ECHO, value));
                    Step::Ready(Status::OK)
                }
                Poll::Pending => Step::Need,
            }
        }
        fn parked(token: Token, out: &mut Out<'_>) -> Status {
            assert!(put(out, TAG_TOKEN, token));
            Status::NEED
        }
        fn opened(token: Token, out: &mut Out<'_>) -> Status {
            assert!(put(out, TAG_TOKEN, token));
            Status::OK
        }

        /// Plain: answers plugin + head number + the length of blob 0 + the clock handed in.
        fn call<const S: usize>(
            p: &u64,
            _h: &'static Host,
            args: Args<'_>,
            out: &mut Out<'_>,
        ) -> Status {
            let (Some(n), Some(blob)) = (first(&args), args.blob(0)) else {
                return Status::FAULT;
            };
            let clock = shim::mono_ns();
            assert_eq!(clock, args.mono_ns());
            if put(out, TAG_ECHO, *p + u64::from(n) + blob.len() as u64 + clock) {
                Status::OK
            } else {
                Status::FAULT
            }
        }
        /// Opens: the session's state is the head number.
        fn begin<const S: usize>(
            _p: &u64,
            _h: &'static Host,
            args: Args<'_>,
            _out: &mut Out<'_>,
        ) -> Result<Live, Status> {
            first(&args)
                .map(|n| Live(u64::from(n)))
                .ok_or(Status::FAULT)
        }
        /// On a session: adds the head number to the session and answers the sum.
        fn on<const S: usize>(
            _p: &u64,
            _h: &'static Host,
            s: &mut Live,
            args: Args<'_>,
            out: &mut Out<'_>,
        ) -> Status {
            let Some(n) = first(&args) else {
                return Status::FAULT;
            };
            s.0 += u64::from(n);
            if put(out, TAG_ECHO, s.0) {
                Status::OK
            } else {
                Status::FAULT
            }
        }
        /// Ends: answers the session's last state.
        fn end<const S: usize>(
            _p: &u64,
            _h: &'static Host,
            s: Live,
            _args: Args<'_>,
            out: &mut Out<'_>,
        ) -> Status {
            if put(out, TAG_ECHO, s.0) {
                Status::OK
            } else {
                Status::FAULT
            }
        }
        /// Starts: pends as many times as the head's number says (once without a head), then answers the length
        /// of blob 0, read inside the chain. The future holds a [`ChainDrop`].
        fn start<'i, const S: usize>(
            _p: &'i u64,
            _h: &'static Host,
            args: ChainArgs<'_>,
        ) -> Option<(ChainFut<'i, u64>, ())> {
            let blob = args.blob(0)?;
            let mut pends = match args.head().get(..4) {
                Some(n) => u32::from_le_bytes(n.try_into().ok()?),
                None => 1,
            };
            let counted = ChainDrop;
            Some((
                Box::pin(core::future::poll_fn(move |_| {
                    let _held = &counted;
                    if pends == 0 {
                        Poll::Ready(blob.with(|bytes| bytes.len() as u64))
                    } else {
                        pends -= 1;
                        Poll::Pending
                    }
                })),
                (),
            ))
        }
    }

    static TABLE: Table<Fx, 5> = Table::new([
        shim::plain::<Fx, PLAIN>(),
        shim::opens::<Fx, OPENS>(),
        shim::on_session::<Fx, ON>(),
        shim::ends::<Fx, ENDS>(),
        shim::starts::<Fx, STARTS>(),
    ]);
    static STAMP: StampBytes = {
        let mut bytes = [0u8; STAMP_SIZE];
        bytes[STAMP_KIND_AT] = KindCode::Plane as u8;
        StampBytes(bytes)
    };
    static PLUGIN: LinkedPlugin = plugin::<Fx, kind::Plane, 5>(&TABLE, &STAMP, Str::EMPTY);

    fn lease() -> OutLease<'static> {
        OutLease::new(vec![0; 256], 256).expect("a free ACTIVE slot")
    }
    /// The last TAG_ECHO value of an answer.
    fn echo(lease: &OutLease) -> Option<u64> {
        lease.with_answer(|answer| {
            records(answer)
                .filter(|(tag, _)| *tag == TAG_ECHO)
                .last()
                .and_then(|(_, body)| u64_of(body))
        })
    }
    fn opened() -> Instance<kind::Plane> {
        let image = Admitted::linked(&PLUGIN).expect("the fixture header is whole");
        assert_eq!(image.entries(), 5);
        let mut out = lease();
        let OpenAnswer::Done(Status::OK, Some(inst)) =
            image.open::<kind::Plane>(&HOST, Vec::new(), 0, &mut out)
        else {
            panic!("the fixture opens");
        };
        inst
    }
    fn instance() -> Arc<Instance<kind::Plane>> {
        Arc::new(opened())
    }

    /// rc.2 HANDSHAKE: core drains every instance before it closes it. An image that states no drain of its own (this
    /// fixture implements `Image` by hand, without `drain`) has nothing of its own to stop: its drain answers OK
    /// with no records, never FAULT, so stopping it is never charged as a contract break. Its health stays FAULT: core
    /// asks for health only from an image that states one.
    #[test]
    fn an_image_without_its_own_drain_drains_ok_and_has_no_health() {
        let inst = opened();
        let mut out = lease();
        assert_eq!(inst.drain(0, &mut out), Status::OK);
        assert_eq!(out.with_answer(<[u8]>::len), 0, "no records");
        drop(out);
        let mut out = lease();
        assert_eq!(inst.health(&mut out), Status::FAULT);
    }

    #[test]
    fn a_plain_call_reads_head_blobs_and_the_clock() {
        let inst = instance();
        let head = 7u32.to_le_bytes();
        let blobs = [Bytes::new(b"abc")];
        let mut out = lease();
        let call = Call::new(20, &head, &[], &blobs);
        assert_eq!(inst.call(PLAIN, &call, &mut out), Status::OK);
        assert_eq!(echo(&out), Some(1000 + 7 + 3 + 20));
        assert_eq!(shim::mono_ns(), 0, "the clock is the entry's only");
    }

    /// The growth cases of C.3a: bytes appended to `head`, a text and a blob appended at the end, are
    /// invisible to an image that does not know them; a call shorter than the image knows is FAULT; an
    /// entry the image does not have is FAULT.
    #[test]
    fn the_shape_grows_by_prefix() {
        let inst = instance();
        let mut head = 7u32.to_le_bytes().to_vec();
        head.extend_from_slice(&[9; 12]);
        let texts = [Str::new("a text this image does not know")];
        let blobs = [Bytes::new(b"abc"), Bytes::new(b"a later blob")];
        let mut out = lease();
        let call = Call::new(0, &head, &texts, &blobs);
        assert_eq!(inst.call(PLAIN, &call, &mut out), Status::OK);
        assert_eq!(echo(&out), Some(1000 + 7 + 3));
        drop(out);
        let mut out = lease();
        assert_eq!(inst.call(PLAIN, &Call::EMPTY, &mut out), Status::FAULT);
        drop(out);
        let mut out = lease();
        assert_eq!(inst.call(5, &call, &mut out), Status::FAULT);
    }

    #[test]
    fn a_session_is_reached_only_through_its_handle() {
        let inst = instance();
        let three = 3u32.to_le_bytes();
        let four = 4u32.to_le_bytes();
        let mut out = lease();
        let (status, session) = inst.open_session(OPENS, &Call::new(0, &three, &[], &[]), &mut out);
        assert_eq!(status, Status::OK);
        let mut session = session.expect("OK with a leading session token");
        drop(out);
        // A session method called plainly carries no token: FAULT, and the session is untouched.
        let mut out = lease();
        assert_eq!(
            inst.call(ON, &Call::new(0, &four, &[], &[]), &mut out),
            Status::FAULT
        );
        drop(out);
        let mut out = lease();
        assert_eq!(
            session.call(ON, &Call::new(0, &four, &[], &[]), &mut out),
            Status::OK
        );
        assert_eq!(echo(&out), Some(7));
        drop(out);
        let mut out = lease();
        assert_eq!(session.end(ENDS, &Call::EMPTY, &mut out), Status::OK);
        assert_eq!(echo(&out), Some(7));
    }

    #[test]
    fn an_async_start_keeps_its_blob_and_refuses_one_it_does_not_hold() {
        let inst = instance();
        let mut bufs = ChainBufs::new();
        let at = bufs.push(b"kept!".to_vec());
        let mut out = lease();
        let started = inst.start(
            STARTS,
            bufs,
            |bufs, cross| cross(&Call::new(0, &[], &[], &[bufs.get(at)])),
            &mut out,
        );
        let Started::Need(mut chain) = started else {
            panic!("the first poll pends");
        };
        drop(out);
        let mut out = lease();
        assert!(matches!(
            chain.resume(Vec::new(), &mut out),
            Resumed::Done(Status::OK, None)
        ));
        assert_eq!(echo(&out), Some(5));
        drop(out);
        // A blob outside the chain's kept buffers never crosses.
        let stray = b"on the caller's stack".to_vec();
        let mut out = lease();
        let started = inst.start(
            STARTS,
            ChainBufs::new(),
            |_, cross| cross(&Call::new(0, &[], &[], &[Bytes::new(&stray)])),
            &mut out,
        );
        assert!(matches!(started, Started::Done(Status::FAULT)));
    }

    fn open_session(inst: &Arc<Instance<kind::Plane>>, n: u32) -> Session<kind::Plane> {
        let head = n.to_le_bytes();
        let (status, session) =
            inst.open_session(OPENS, &Call::new(0, &head, &[], &[]), &mut lease());
        assert_eq!(status, Status::OK);
        session.expect("OK with a leading session token")
    }

    fn on(session: &mut Session<kind::Plane>) -> Status {
        let one = 1u32.to_le_bytes();
        session.call(ON, &Call::new(0, &one, &[], &[]), &mut lease())
    }

    /// A chain of `inst` that pends `needs` times before it answers.
    fn start(inst: &Instance<kind::Plane>, needs: u32) -> Chain<'_, kind::Plane> {
        let head = needs.to_le_bytes();
        let mut bufs = ChainBufs::new();
        let at = bufs.push(b"chain".to_vec());
        let started = inst.start(
            STARTS,
            bufs,
            |bufs, cross| cross(&Call::new(0, &head, &[], &[bufs.get(at)])),
            &mut lease(),
        );
        let Started::Need(chain) = started else {
            panic!("a chain that NEEDs is parked");
        };
        chain
    }

    fn resume(chain: &mut Chain<'_, kind::Plane>) -> Resumed<kind::Plane> {
        chain.resume(Vec::new(), &mut lease())
    }

    fn drops() -> (u32, u32) {
        (SESSION_DROPS.get(), CHAIN_DROPS.get())
    }

    /// C-TOKEN-SPACE, the shim arm (IF §14; §2, §6.4 steps 4 and 5; GetBusbar/busbar#266 part 2): with a live
    /// session and a live chain at the same index of one instance (their tokens differ in bit 63 only), a
    /// session token passed to `resume`, and a chain token passed to a session method or to `end`, are FAULT
    /// and touch nothing; a chain token passed to `cancel` with a live session at the same index drops only
    /// the chain it names, and is a no-op once stale; a session-space token at a live chain's slot is a
    /// no-op. The drop counters show nothing is ever dropped by the other space's token.
    #[test]
    fn a_token_of_the_other_space_never_cross_drops() {
        let inst = instance();
        let (sessions, chains) = drops();
        let mut session = open_session(&inst, 0);
        let mut chain = start(&inst, 2);
        let (_, index, _) = unpack(session.token());
        assert_eq!(
            unpack(chain.token()).1,
            index,
            "the same index in both tables"
        );
        assert_eq!(
            session.token() & !TOKEN_SESSION,
            chain.token(),
            "the two tokens differ in bit 63 only"
        );

        // A session token passed to `resume`: FAULT, and the chain at that index is not polled.
        let mut forged = Chain {
            owner: Owner::Instance(&*inst),
            tok: session.token(),
            bufs: ChainBufs::new(),
        };
        assert!(matches!(
            resume(&mut forged),
            Resumed::Done(Status::FAULT, None)
        ));
        forged.tok = 0;
        drop(forged);
        assert_eq!(drops(), (sessions, chains), "nothing dropped");

        // A chain token passed to a session method, and to the consuming `end`: FAULT.
        let mut forged = Session::<kind::Plane> {
            inst: Arc::clone(&inst),
            tok: chain.token(),
            _ns: PhantomData,
        };
        assert_eq!(on(&mut forged), Status::FAULT);
        assert_eq!(forged.end(ENDS, &Call::EMPTY, &mut lease()), Status::FAULT);
        assert_eq!(drops(), (sessions, chains), "nothing dropped");

        // Both are intact: the session answers, and the chain still has its second NEED to make.
        assert_eq!(on(&mut session), Status::OK);
        assert!(
            matches!(resume(&mut chain), Resumed::Need),
            "the forged resume never polled the chain"
        );

        // A chain token passed to `cancel` with a live session at the same index: its own chain only.
        let header = inst.image.header();
        assert_eq!(cancel_raw(header, inst.ptr(), chain.token()), Status::OK);
        assert_eq!(drops(), (sessions, chains + 1), "the chain the token names");
        assert_eq!(
            cancel_raw(header, inst.ptr(), chain.token()),
            Status::OK,
            "stale now: a no-op"
        );
        drop(chain);
        assert_eq!(drops(), (sessions, chains + 1), "never the session");
        assert_eq!(on(&mut session), Status::OK, "the session still answers");

        // A session-space token at a live chain's slot (its index and generation): a no-op.
        let mut next = start(&inst, 1);
        assert_eq!(
            unpack(next.token()).1,
            index,
            "the chain table hands the slot back"
        );
        assert_eq!(
            cancel_raw(header, inst.ptr(), next.token() | TOKEN_SESSION),
            Status::OK
        );
        assert_eq!(drops(), (sessions, chains + 1));
        assert!(matches!(resume(&mut next), Resumed::Done(Status::OK, None)));
        assert_eq!(drops(), (sessions, chains + 2));
        assert_eq!(on(&mut session), Status::OK);
        drop(session);
        assert_eq!(
            drops(),
            (sessions + 1, chains + 2),
            "its own cancel drops it, once"
        );
    }

    std::thread_local! {
        /// What [`record_scope`] saw: (owner, the status `cancel` answered).
        static SCOPED: RefCell<Vec<(u32, Status)>> = const { RefCell::new(Vec::new()) };
    }

    fn record_scope(owner: u32, cancel: &mut dyn FnMut() -> Status) {
        let status = cancel();
        SCOPED.with_borrow_mut(|seen| seen.push((owner, status)));
    }

    /// GetBusbar/busbar#271 (busbar-ffi half): a dropped session's cancel runs once, inside the scope its
    /// instance was given, as that scope's owner, and the scope gets the status the plugin answered (so the
    /// host can report a FAULT); `end` leaves nothing to cancel; an instance without a scope still cancels.
    #[test]
    fn a_dropped_session_cancels_inside_its_instances_scope() {
        let inst = Arc::new(opened().with_cancel_scope(7, record_scope));
        let (sessions, chains) = drops();
        let session = open_session(&inst, 0);
        drop(session);
        assert_eq!(drops(), (sessions + 1, chains), "the cancel dropped it");
        assert_eq!(
            SCOPED.with_borrow_mut(core::mem::take),
            [(7, Status::OK)],
            "one cancel, through the scope, with its status"
        );

        let session = open_session(&inst, 0);
        assert_eq!(session.end(ENDS, &Call::EMPTY, &mut lease()), Status::OK);
        assert_eq!(drops(), (sessions + 2, chains));
        assert!(
            SCOPED.with_borrow_mut(core::mem::take).is_empty(),
            "an ended session is not cancelled"
        );

        let plain = instance();
        drop(open_session(&plain, 0));
        assert_eq!(drops(), (sessions + 3, chains), "no scope: a plain cancel");
        assert!(SCOPED.with_borrow_mut(core::mem::take).is_empty());
    }
}
