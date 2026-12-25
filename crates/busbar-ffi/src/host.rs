// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side plugin FFI runtime: `OutLease`/`grow`, crypto `Arena`, `Instance`, `Session`, and `Chain`.

use core::cell::{Cell, RefCell};
use core::ffi::c_void;
use core::marker::PhantomData;
use std::sync::Arc;

use zerocopy::{FromBytes, Immutable, KnownLayout};

use crate::header::Plugin;
use crate::image::Admitted;
use crate::raw::{Bytes, Ctx, Host, KindCode, RawLent, RawOut, Status, TOKEN_SESSION, Token};
use crate::shim::bytes_have_finish_closed as has_finish_closed;
use crate::vt::{Call, Entry, Kind};

#[cfg(test)]
#[cfg(not(loom))]
#[path = "host_tests.rs"]
mod side_tests;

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

    #[cfg(test)]
    #[test]
    fn out_append_secret_growth_and_arena_lend_use_protected_copy() {
        let mut lease = OutLease::new(vec![0u8; 4 << 10], 64 << 10).expect("a lease");
        let first = [0x5au8; 3000];
        let second = [0x3cu8; 3000];
        crate::raw::reset_secret_copied_bytes();
        {
            let mut out = Out::new(lease.arm(), &HOST);
            assert!(out.append_secret(&first));
            assert!(out.append_secret(&second));
        }
        assert!(
            crate::raw::secret_copied_bytes() >= first.len() * 2 + second.len(),
            "append_secret + host::grow prefix migration must use protected copy"
        );
        lease.with_answer(|bytes| {
            assert_eq!(bytes.len(), first.len() + second.len());
            assert_eq!(&bytes[..first.len()], &first);
            assert_eq!(&bytes[first.len()..], &second);
        });
        let (buf, len) = lease.into_buf();
        assert!(buf[len..].iter().all(|&b| b == 0));

        let mut arena = Arena::new(256);
        let key = b"crypto-material-canary-0123456789";
        crate::raw::reset_secret_copied_bytes();
        HOST.scoped(|ctx| {
            let lent = arena.lend(ctx, key).expect("lend");
            assert_eq!(lent.get(), key);
        });
        assert_eq!(crate::raw::secret_copied_bytes(), key.len());
        let used = arena.drain();
        used.fill(0);
        assert!(used.iter().all(|&b| b == 0));
    }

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
                exposed,
                ..
            }) = stack.entries[at].as_mut()
            else {
                panic!("an owned block");
            };
            // Raw writes past the stated length across the whole exposed window.
            buf[3..*exposed].fill(0xEE);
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
        assert_eq!(lease.raw.cap(), 8 << 10);
        let now = POOLED.get();
        assert_eq!((now.0 - taken, now.1 - given), (1, 1), "one take, one give");
        assert!(now.2, "the block given back is all zero");
        let (buf, _) = lease.into_buf();
        assert_eq!(buf.len(), 64 << 10);
    }

    #[test]
    fn a_lent_block_larger_than_max_out_is_writable_only_to_max_out() {
        let grow_cap = 10 << 10;
        let mut grow_lease = OutLease::new(vec![0u8; 4 << 10], grow_cap).expect("a lease");
        assert!(grow(grow_lease.arm(), 5 << 10));
        assert_eq!(grow_lease.raw.cap(), 8 << 10);
        assert!(grow(grow_lease.arm(), 9 << 10));
        assert_eq!(grow_lease.raw.cap(), grow_cap);
        assert!(!grow(grow_lease.arm(), grow_cap + 1));
        assert_eq!(grow_lease.raw.cap(), grow_cap);
        drop(grow_lease);

        let max_out = 128 << 10;
        let mut lease = OutLease::new(vec![0u8; 1 << 20], max_out).expect("a lease");
        assert_eq!(
            lease.raw.cap(),
            WINDOW_QUANTUM,
            "initial window is one exposure quantum"
        );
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

    #[test]
    fn a_large_clean_block_exposes_only_one_initial_base_page() {
        let lease = OutLease::new(vec![0u8; 64 << 10], 64 << 20).expect("a lease");
        assert_eq!(
            lease.raw.cap(),
            WINDOW_QUANTUM,
            "initial exposure of a large pooled block must not exceed one quantum"
        );
        let (buf, len) = lease.into_buf();
        assert_eq!((buf.len(), len), (64 << 10, 0));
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

std::thread_local! {
    /// `Host::scoped` calls now live on this thread.
    static SCOPES: Cell<usize> = const { Cell::new(0) };
    /// What [`once_unscoped`] held back until the last of them ends.
    static UNSCOPED: Cell<Option<fn()>> = const { Cell::new(None) };
}

/// One live `Host::scoped` call: bytes lent under its brand may still be borrowed until this drops.
pub(crate) struct LiveScope {
    _thread: PhantomData<std::rc::Rc<()>>,
}

impl LiveScope {
    pub(crate) fn enter() -> Self {
        SCOPES.set(SCOPES.get() + 1);
        Self {
            _thread: PhantomData,
        }
    }
}

impl Drop for LiveScope {
    fn drop(&mut self) {
        let left = SCOPES.get() - 1;
        SCOPES.set(left);
        if left == 0
            && let Some(run) = UNSCOPED.take()
        {
            run();
        }
    }
}

/// Runs `run` once no `Host::scoped` call is live on this thread: now, or as the outermost one ends (on return
/// and on unwind). Reuse of an [`Arena`] waits here, so no loan is rewritten while its brand lives. One `run` is
/// held at a time; a later one replaces it.
pub fn once_unscoped(run: fn()) {
    if SCOPES.get() == 0 {
        run();
    } else {
        UNSCOPED.set(Some(run));
    }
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

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, KnownLayout)]
struct RecHead {
    tag: u16,
    _r: u16,
    len: u32,
}
const TAG_TOKEN: u16 = 0x0003;
const TAG_INSTANCE: u16 = 0x0009;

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

fn leading_session(answer: &[u8]) -> Option<Token> {
    let (tag, body) = records(answer).next()?;
    let tok = u64_of(body)?;
    (tag == TAG_TOKEN && tok & TOKEN_SESSION != 0).then_some(tok)
}

fn chain_token(answer: &[u8]) -> Option<Token> {
    let (_, body) = records(answer).find(|(tag, _)| *tag == TAG_TOKEN)?;
    let tok = u64_of(body)?;
    (tok != 0 && tok & TOKEN_SESSION == 0).then_some(tok)
}

/// Maximum nested plugin entries per thread.
pub const DEPTH: usize = 16;

struct Active {
    serial: u64,
    identity: usize,
    max_out: usize,
    // End of the writable window the plugin was given (`RawOut::cap`), so `into_buf` wipes `[len, exposed)`: an entry
    // may write its whole window and report fewer bytes.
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

    #[cfg(test)]
    #[cfg(not(loom))]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn push(&mut self, active: Active) -> Result<(), Active> {
        let Some(entry) = self.entries.get_mut(self.len) else {
            return Err(active);
        };
        *entry = Some(active);
        self.len += 1;
        Ok(())
    }

    #[inline]
    fn last_mut(&mut self) -> Option<&mut Active> {
        self.entries.get_mut(self.len.checked_sub(1)?)?.as_mut()
    }

    #[inline]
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

    #[inline]
    fn owned_mut(&mut self, serial: u64) -> Option<&mut Vec<u8>> {
        let at = self.index_of(serial)?;
        match &mut self.entries.get_mut(at)?.as_mut()?.buf {
            ActiveBuffer::Owned(buf) => Some(buf),
            ActiveBuffer::Fixed => None,
        }
    }

    #[inline]
    fn remove(&mut self, serial: u64) -> Option<Active> {
        let at = self.index_of(serial)?;
        let removed = self.entries[at].take()?;
        let last = self.len - 1;
        if at != last {
            for index in at..last {
                self.entries[index] = self.entries[index + 1].take();
            }
        }
        self.len = last;
        Some(removed)
    }
}

std::thread_local! {
    static ACTIVE: RefCell<ActiveStack> = const { RefCell::new(ActiveStack::new()) };
    static NEXT_LEASE: Cell<u64> = const { Cell::new(0) };
    static GROWN: Cell<u64> = const { Cell::new(0) };
}

/// Per-entry output buffer registration (`!Send`, thread-local `ACTIVE` stack).
pub struct OutLease<'buf> {
    raw: RawOut,
    serial: u64,
    fixed: Option<&'buf mut [u8]>,
    _thread: PhantomData<*mut ()>,
}

impl OutLease<'static> {
    /// Zeroes and leases `buf` for one entry, growing up to `max_out`. Returns `None` if `DEPTH` is reached.
    pub fn new(mut buf: Vec<u8>, max_out: usize) -> Option<Self> {
        buf.fill(0);
        Self::clean(buf, max_out).ok()
    }

    /// Leases an already-zeroed `buf` without re-zeroing; writable window is clamped to `min(buf.len(), max_out)`.
    /// `Err` hands `buf` back untouched when `DEPTH` is reached.
    pub fn clean(mut buf: Vec<u8>, max_out: usize) -> Result<Self, Vec<u8>> {
        let window = window_of(WINDOW_QUANTUM, 0, buf.len(), max_out);
        let raw = RawOut::over(buf.get_mut(..window).unwrap_or(&mut []));
        let Some(serial) = NEXT_LEASE.get().checked_add(1) else {
            return Err(buf);
        };
        let active = Active {
            serial,
            identity: 0,
            max_out,
            exposed: window,
            buf: ActiveBuffer::Owned(buf),
        };
        if let Err(refused) = ACTIVE.with_borrow_mut(|stack| stack.push(active)) {
            return Err(match refused.buf {
                ActiveBuffer::Owned(buf) => buf,
                ActiveBuffer::Fixed => Vec::new(),
            });
        }
        NEXT_LEASE.set(serial);
        Ok(OutLease {
            raw,
            serial,
            fixed: None,
            _thread: PhantomData,
        })
    }

    /// Lends caller-owned fixed storage `buf` to one synchronous entry without allocation or growth.
    ///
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
        if pushed.is_err() {
            return None;
        }
        NEXT_LEASE.set(serial);
        // Guarantees unregistration even if the closure unwinds or replaces and forgets `lease`.
        let _registration = FixedRegistration(serial);
        // Repoint after moving `buf` into `lease` so Stacked Borrows provenance stays valid under Miri.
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
    pub fn len(&self) -> usize {
        self.raw.len()
    }
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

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

    /// Passes the written `[0, len)` answer slice to `f`, which may lease and enter other entries: the buffer is out
    /// of `ACTIVE` while `f` runs, so a second read of this same lease inside `f` sees no bytes.
    pub fn with_answer<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        let len = self.raw.len();
        if let Some(buf) = &self.fixed {
            return f(buf.get(..len).unwrap_or(&[]));
        }
        let read = ReadAnswer::of(self.serial);
        f(read.buf.get(..len).unwrap_or(&[]))
    }

    /// Reclaims an owned buffer after wiping `[len, exposed)` so pooled blocks carry no trailing bytes. The length
    /// returned never passes the buffer, whatever the plugin wrote.
    #[inline]
    pub fn into_buf(self) -> (Vec<u8>, usize) {
        let len = self.raw.len();
        let active = ACTIVE.with_borrow_mut(|stack| stack.remove(self.serial));
        let (buf, len) = match active {
            Some(Active {
                buf: ActiveBuffer::Owned(mut buf),
                exposed,
                ..
            }) => {
                let (len, end) = (len.min(buf.len()), exposed.min(buf.len()));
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

/// An owned answer buffer out of `ACTIVE` for one read; put back on drop, on unwind too.
struct ReadAnswer {
    serial: u64,
    buf: Vec<u8>,
}

impl ReadAnswer {
    fn of(serial: u64) -> Self {
        let buf = ACTIVE.with_borrow_mut(|stack| stack.owned_mut(serial).map(core::mem::take));
        Self {
            serial,
            buf: buf.unwrap_or_default(),
        }
    }
}

impl Drop for ReadAnswer {
    fn drop(&mut self) {
        let _ = ACTIVE.try_with(|stack| {
            if let Some(slot) = stack.borrow_mut().owned_mut(self.serial) {
                core::mem::swap(slot, &mut self.buf);
            }
        });
        // Empty once swapped back. Otherwise its lease is gone and nothing else wipes it.
        self.buf.fill(0);
        core::hint::black_box(&self.buf);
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

/// Appends a host-service answer into plugin-owned `raw` without growing; returns false if it does not fit.
pub fn answer(raw: &mut RawOut, bytes: &[u8]) -> bool {
    crate::raw::Out::new(raw, &NO_GROW).append(bytes)
}

/// The host's side of a held call blob (`SERVICE_HOLD` / `SERVICE_RELEASE`).
///
/// A plugin reads a `HeldBytes` with no borrow behind it, so the retention contract of `Host::retaining` is met here
/// and not left to the safe crate that builds the table: `table` serves both ids itself, and `HELD` keeps one
/// reference to the owner of the span from before the OK until RELEASE.
pub mod lend {
    use core::hash::BuildHasher as _;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
    use std::collections::HashMap;
    use std::collections::hash_map::{Entry, RandomState};
    use std::sync::{Arc, LazyLock, Mutex, PoisonError};

    use crate::raw::{Ctx, Host, HostFns, RawOut, SERVICE_HOLD, SERVICE_RELEASE, Status};
    use crate::vt::Call;

    /// Memory core may lend past a call: immutable bytes behind a refcount (core's request snapshot).
    pub trait Lendable: Send + Sync + 'static {
        /// The bytes, the same address and content for as long as any reference to the owner lives. They are a
        /// shared borrow of the owner, so one kept reference keeps them valid whatever a safe implementation does.
        fn lent(&self) -> &[u8];
    }

    /// One reference to lendable memory.
    pub type Owner = Arc<dyn Lendable>;

    /// A host service entry ([`HostFns::service`]).
    pub type Service =
        for<'e, 'a, 'o> extern "C" fn(Ctx<'e>, u64, &'a Call<'a>, &'o mut RawOut) -> Status;

    /// What the host behind a [`table`] supplies.
    pub trait Lender {
        /// Serves every id but HOLD and RELEASE.
        const SERVICE: Service;
        /// The owner this thread lends for the running call.
        fn offered() -> Option<Owner>;
        /// Runs `body`, catching its panic: nothing may unwind into the plugin.
        fn contain(body: impl FnOnce());
    }

    /// The host table over `fns` whose HOLD and RELEASE are served here; `fns.service` is replaced.
    pub const fn table<L: Lender>(mut fns: HostFns) -> Host {
        fns.service = Some(service::<L>);
        Host::retaining(fns)
    }

    extern "C" fn service<L: Lender>(
        ctx: Ctx<'_>,
        id: u64,
        call: &Call<'_>,
        out: &mut RawOut,
    ) -> Status {
        // Set only by a body that ran to its end, so a `contain` that skips it cannot answer OK.
        let mut status = Status::FAULT;
        match id {
            SERVICE_HOLD => L::contain(|| status = hold(L::offered(), call, out)),
            SERVICE_RELEASE => L::contain(|| status = release(call)),
            _ => return (L::SERVICE)(ctx, id, call, out),
        }
        status
    }

    /// Whether `span` lies wholly inside `owner`'s bytes (address range, never content).
    pub fn within(owner: &dyn Lendable, addr: usize, len: usize) -> bool {
        let bytes = owner.lent();
        let start = bytes.as_ptr().addr();
        len != 0
            && addr >= start
            && addr
                .checked_add(len)
                .is_some_and(|end| end <= start.saturating_add(bytes.len()))
    }

    /// Live holds at most, over every plugin. Past it HOLD is REFUSED and the plane copies, so no plugin can pin
    /// request snapshots without end.
    pub const HOLDS_MAX: usize = 1 << 16;

    static LIVE: AtomicUsize = AtomicUsize::new(0);

    /// One held blob, counted in `LIVE`: the owner reference that keeps it alive, and the span it was held for.
    struct Held {
        _owner: Owner,
        addr: usize,
        len: usize,
    }

    impl Held {
        /// None at [`HOLDS_MAX`].
        fn new(owner: Owner, addr: usize, len: usize) -> Option<Held> {
            LIVE.fetch_update(Relaxed, Relaxed, |live| {
                (live < HOLDS_MAX).then_some(live + 1)
            })
            .ok()?;
            Some(Held {
                _owner: owner,
                addr,
                len,
            })
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            LIVE.fetch_sub(1, Relaxed);
        }
    }

    const SHARDS: usize = 64;

    /// Every live hold, by handle, in shards so the request path's HOLD and RELEASE rarely share a lock.
    static HELD: LazyLock<Vec<Mutex<HashMap<u64, Held>>>> =
        LazyLock::new(|| (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect());
    static NEXT: AtomicU64 = AtomicU64::new(1);
    /// This process's secret handle key. The handle is what authorizes a RELEASE, and any safe plugin code can call
    /// RELEASE, so a handle is a keyed hash of the count and never the count: knowing one tells nothing of another.
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);

    fn shard(handle: u64) -> &'static Mutex<HashMap<u64, Held>> {
        let at = usize::try_from(handle % SHARDS as u64).unwrap_or(0);
        &HELD[at]
    }

    /// Keeps `held` under a fresh handle that no live hold has.
    fn keep(held: Held) -> u64 {
        loop {
            let handle = KEY.hash_one(NEXT.fetch_add(1, Relaxed));
            let mut shard = shard(handle).lock().unwrap_or_else(PoisonError::into_inner);
            if let Entry::Vacant(slot) = shard.entry(handle) {
                slot.insert(held);
                return handle;
            }
        }
    }

    /// How many holds are live (tests, and a gauge's reading).
    pub fn held_count() -> usize {
        HELD.iter()
            .map(|s| s.lock().unwrap_or_else(PoisonError::into_inner).len())
            .sum()
    }

    /// HOLD: OK + the handle when blob 0 lies inside `owner`, the current offer, and fewer than [`HOLDS_MAX`] holds
    /// are live; otherwise REFUSED; a call without a blob or an answer block without room for the handle is FAULT.
    /// The blob is the plugin's word, so only its address range is judged and no byte of it is read.
    fn hold(owner: Option<Owner>, call: &Call<'_>, out: &mut RawOut) -> Status {
        let Some(blob) = call.blobs().first() else {
            return Status::FAULT;
        };
        let (addr, len) = blob.span();
        let Some(held) = owner
            .filter(|owner| within(&**owner, addr, len))
            .and_then(|owner| Held::new(owner, addr, len))
        else {
            return Status::REFUSED;
        };
        let handle = keep(held);
        if !super::answer(out, &handle.to_le_bytes()) {
            let gone = shard(handle)
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&handle);
            drop(gone);
            return Status::FAULT;
        }
        Status::OK
    }

    /// RELEASE: head = the handle; blob 0 = the held span. OK when that handle holds exactly that span (the
    /// owner reference is dropped); FAULT otherwise, and nothing is released.
    fn release(call: &Call<'_>) -> Status {
        let handle = call
            .head()
            .get(..8)
            .and_then(|head| head.try_into().ok())
            .map(u64::from_le_bytes);
        let (Some(handle), Some(blob)) = (handle, call.blobs().first()) else {
            return Status::FAULT;
        };
        let (addr, len) = blob.span();
        let mut held = shard(handle).lock().unwrap_or_else(PoisonError::into_inner);
        match held.get(&handle) {
            Some(entry) if entry.addr == addr && entry.len == len => {
                let gone = held.remove(&handle);
                drop(held);
                drop(gone);
                Status::OK
            }
            _ => Status::FAULT,
        }
    }
}

/// Grows the top `ACTIVE` output buffer by `need` up to `max_out`, zeroing and recycling the old block.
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
        // No allocation passes `isize::MAX`: asking for one would panic inside the plugin's callback.
        let max_out = top.max_out.min(isize::MAX as usize);
        if want > max_out {
            return false;
        }
        let ActiveBuffer::Owned(buf) = &mut top.buf else {
            return true;
        };
        if want <= top.exposed {
            return true;
        }
        if want <= buf.len() {
            top.exposed = window_of(want, top.exposed, buf.len(), max_out);
            raw.repoint(buf.get_mut(..top.exposed).unwrap_or(&mut []));
            return true;
        }
        let recycler = RECYCLER.get();
        let mut next = grown_block(recycler, want, buf.len(), max_out);
        GROWN.set(GROWN.get().wrapping_add(1));
        let old_exposed = top.exposed;
        top.exposed = window_of(want, old_exposed, next.len(), max_out);
        if let (Some(dst), Some(src)) = (next.get_mut(..len), buf.get(..len)) {
            crate::raw::copy_secret_bytes(dst, src);
        }
        let wipe_end = old_exposed.min(buf.len());
        if let Some(used) = buf.get_mut(..wipe_end) {
            used.fill(0);
            core::hint::black_box(&*used);
        }
        raw.repoint(next.get_mut(..top.exposed).unwrap_or(&mut []));
        let outgrown = core::mem::replace(buf, next);
        if let Some(recycler) = recycler {
            (recycler.give)(outgrown);
        }
        true
    })
}

/// Initial writable exposure quantum inside a class-0 block (1 KiB; grows 1 KiB -> 2 KiB -> 4 KiB).
const WINDOW_QUANTUM: usize = 1 << 10;

/// Output buffer size classes (4 KiB, 64 KiB, 1 MiB, 16 MiB).
pub const CLASSES: [usize; 4] = [4 << 10, 64 << 10, 1 << 20, 16 << 20];

// How much of a `block`-byte buffer the plugin may write once `want` bytes fit: grows geometrically from
// 1 KiB (`1024 -> 2048 -> 4096`) inside a 4 KiB block, then in 4 KiB (`CLASSES[0]`) steps above 4 KiB.
fn window_of(want: usize, exposed: usize, block: usize, max_out: usize) -> usize {
    let cap = block.min(max_out);
    let target = want.max(exposed.saturating_mul(2)).min(cap);
    let step = if target < CLASSES[0] {
        WINDOW_QUANTUM
    } else {
        CLASSES[0]
    };
    target
        .checked_next_multiple_of(step)
        .unwrap_or(cap)
        .min(cap)
}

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

// Smallest pooled class (`<= 1 MiB`) fitting `want`, or next power of two past 1 MiB to avoid 16 MiB page-fault jumps for 1-8 MiB answers.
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

/// Hooks connecting `grow` to a process-wide zeroed buffer cache.
#[derive(Clone, Copy)]
pub struct BlockRecycler {
    pub take: fn(usize) -> Option<Vec<u8>>,
    pub give: fn(Vec<u8>),
}

static RECYCLER: std::sync::OnceLock<BlockRecycler> = std::sync::OnceLock::new();

/// Installs the global [`BlockRecycler`] once; subsequent calls are ignored.
pub fn recycle_blocks(recycler: BlockRecycler) {
    let _ = RECYCLER.set(recycler);
}

/// Number of output buffer growths performed on this thread.
pub fn grows_on_this_thread() -> u64 {
    GROWN.get()
}

/// Fixed-capacity append-only per-thread crypto arena backing [`RawLent`].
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

    /// Appends `src` and returns a `'e`-scoped slice, or `None` if remaining capacity is insufficient.
    pub fn lend<'e>(&mut self, ctx: Ctx<'e>, src: &[u8]) -> Option<RawLent<'e>> {
        let end = self.len.checked_add(src.len())?;
        if end > self.store.len() {
            return None;
        }
        if src.is_empty() {
            return Some(RawLent::EMPTY);
        }
        let at = self.store.as_mut_ptr().wrapping_add(self.len);
        // SAFETY: `[len, end)` is within `store` and unaliased (append-only); using `as_mut_ptr`
        // preserves provenance of earlier lent slices and `src` is a separate allocation.
        let dst = unsafe { core::slice::from_raw_parts_mut(at, src.len()) };
        crate::raw::copy_secret_bytes(dst, src);
        self.len = end;
        Some(RawLent::lent(at.cast_const(), src.len(), ctx))
    }

    /// Resets the arena and returns the used slice so the caller can zero it on entry exit.
    pub fn drain(&mut self) -> &mut [u8] {
        let len = core::mem::take(&mut self.len);
        self.store.get_mut(..len).unwrap_or(&mut [])
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        let used = self.drain();
        used.fill(0);
        core::hint::black_box(&*used);
    }
}

/// Host wrapper invoked around `Session::drop` cancellation for owner attribution and fault reporting.
pub type CancelScope = fn(owner: u32, cancel: &mut dyn FnMut() -> Status);

/// Live plugin instance handle; `Drop` invokes `close` only after all borrows and `Arc` sessions end.
pub struct Instance<K: Kind> {
    inst: usize,
    host: &'static Host,
    image: Admitted,
    cancel_scope: Option<(u32, CancelScope)>,
    _k: PhantomData<fn() -> K>,
}

fn invoke<K: Kind>(inst: &Instance<K>, slot: usize, call: &Call<'_>, out: &mut RawOut) -> Status {
    let Some(entry) = inst.image.entry(slot) else {
        return Status::FAULT;
    };
    cross(inst, entry, call, out)
}

fn cross<K: Kind>(inst: &Instance<K>, entry: Entry, call: &Call<'_>, out: &mut RawOut) -> Status {
    // SAFETY: `entry` belongs to `inst.image`, `inst` is alive for `&self` (never overlapping `close`),
    // `call`/`out` live for the call, live tokens only enter via `&mut Session`/`&mut Chain`, async blobs
    // are retained by `ChainBufs`, and `Call::pairs_at` validates pair-marked blobs.
    unsafe { entry(inst.ptr(), inst.host, call, out) }
}

fn cancel_raw(header: &Plugin, inst: *const c_void, tok: Token) -> Status {
    let _teardown = Teardown::enter();
    match header.entries().3 {
        // SAFETY: `cancel` belongs to `header`, `inst` is null or live, and the caller owns `tok` exclusively.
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
        // Checked before the handle exists: dropping an `Instance` calls the plugin's `close`.
        let inst = usize::try_from(u64_of(body).filter(|at| *at != 0)?).ok()?;
        Some(Instance {
            inst,
            host,
            image,
            cancel_scope: None,
            _k: PhantomData,
        })
    }

    /// Attaches an owner ID and cancellation scope used when sessions of this instance drop.
    #[must_use]
    pub fn with_cancel_scope(mut self, owner: u32, scope: CancelScope) -> Self {
        self.cancel_scope = Some((owner, scope));
        self
    }

    pub fn image(&self) -> Admitted {
        self.image
    }

    pub fn entries(&self) -> usize {
        self.image.entries()
    }

    /// Invokes plain vtable entry `slot` without a session token.
    pub fn call(&self, slot: usize, call: &Call<'_>, lease: &mut OutLease) -> Status {
        invoke(self, slot, call, lease.arm())
    }

    /// Invokes the generic `health` lifecycle entry.
    pub fn health(&self, lease: &mut OutLease) -> Status {
        match self.image.header().lifecycle().0 {
            Some(entry) => cross(self, entry, &Call::EMPTY, lease.arm()),
            None => Status::FAULT,
        }
    }

    /// Invokes the generic `drain` lifecycle entry with `deadline_ms`.
    pub fn drain(&self, deadline_ms: u64, lease: &mut OutLease) -> Status {
        let head = deadline_ms.to_le_bytes();
        let call = Call::new(0, &head, &[], &[]);
        match self.image.header().lifecycle().1 {
            Some(entry) => cross(self, entry, &call, lease.arm()),
            None => Status::FAULT,
        }
    }

    /// Invokes session-opening vtable entry `slot` and wraps the leading session `TOKEN`.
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
        let has_fc = K::CODE == KindCode::Plane && lease.with_answer(has_finish_closed);
        match lease.with_answer(leading_session) {
            Some(tok) if has_fc => {
                // Reject a Plane opener that emitted both a leading session TOKEN and FINISH_CLOSED
                // (e.g. a raw/C writer that forgot to retire the slot): cancel immediately so no slot leaks.
                drop(Session::<K> {
                    inst: Arc::clone(self),
                    tok,
                    _ns: PhantomData,
                });
                (Status::FAULT, None)
            }
            Some(tok) => (
                status,
                Some(Session {
                    inst: Arc::clone(self),
                    tok,
                    _ns: PhantomData,
                }),
            ),
            None if has_fc => (Status::OK, None),
            None => (Status::FAULT, None),
        }
    }

    /// Constructs an already-retired session handle (`tok == 0`) for adapters representing
    /// a tokenless `FINISH_CLOSED` opener without an `Option` wrapper; `Drop` is a no-op.
    pub fn retired_session(self: &Arc<Self>) -> Session<K> {
        Session {
            inst: Arc::clone(self),
            tok: 0,
            _ns: PhantomData,
        }
    }

    /// Starts async vtable entry `slot`, refusing any call blob not retained inside `bufs`.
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
                _args: bufs,
                results: ChainBufs::new(),
            }),
            None => Started::Done(Status::FAULT),
        }
    }
}

impl<K: Kind> Drop for Instance<K> {
    fn drop(&mut self) {
        let _teardown = Teardown::enter();
        if let Some(close) = self.image.header().entries().4 {
            // SAFETY: `close` belongs to `self.image` and no `Session` (`Arc`) or `Chain` borrow remains.
            let _ = unsafe { close(self.ptr()) };
        }
    }
}

/// Exclusive handle to a live plugin session (`Send`, `!Sync`); cancels on drop unless consumed by `end`.
pub struct Session<K: Kind> {
    inst: Arc<Instance<K>>,
    tok: Token,
    _ns: PhantomData<Cell<()>>,
}

impl<K: Kind> Session<K> {
    pub fn token(&self) -> Token {
        self.tok
    }
    /// True when this session has already been retired (`FINISH_CLOSED` or `retire()`).
    pub fn is_retired(&self) -> bool {
        self.tok == 0
    }
    pub fn call(&mut self, slot: usize, call: &Call<'_>, lease: &mut OutLease) -> Status {
        if self.tok == 0 {
            return Status::FAULT;
        }
        let status = invoke(&self.inst, slot, &call.on(self.tok), lease.arm());
        if status == Status::OK
            && K::CODE == KindCode::Plane
            && lease.with_answer(has_finish_closed)
        {
            self.tok = 0;
        }
        status
    }
    pub fn end(mut self, slot: usize, call: &Call<'_>, lease: &mut OutLease) -> Status {
        if self.tok == 0 || self.inst.image.entry(slot).is_none() {
            return Status::FAULT;
        }
        let status = invoke(&self.inst, slot, &call.on(self.tok), lease.arm());
        self.tok = 0;
        status
    }
    /// Marks the session token as already retired by the plugin (`FINISH_CLOSED`) so `Drop`
    /// does not issue a redundant `cancel` FFI call.
    pub fn retire(&mut self) {
        self.tok = 0;
    }
}

impl<K: Kind> Drop for Session<K> {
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

/// Argument and result buffers retained immutably for an async chain and zeroed on drop.
#[derive(Default)]
pub struct ChainBufs {
    first: Option<Vec<u8>>,
    first_len: usize,
    give_back: Option<fn(Vec<u8>)>,
    rest: Vec<Vec<u8>>,
}

impl Drop for ChainBufs {
    fn drop(&mut self) {
        self.zero();
        if let (Some(block), Some(give_back)) = (self.first.take(), self.give_back) {
            give_back(block);
        }
    }
}

impl ChainBufs {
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
    pub fn push(&mut self, buf: Vec<u8>) -> usize {
        if self.first.is_none() {
            self.first_len = buf.len();
            self.first = Some(buf);
            return 0;
        }
        self.rest.push(buf);
        self.rest.len()
    }
    /// Retains a pooled `block` (first `len` bytes active) and returns it zeroed to `give_back` on drop.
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
    /// Returns true if `bytes` lies wholly inside a retained buffer (empty slices always pass).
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

/// Exclusive handle to a parked async chain; cancels on drop unless completed.
pub struct Chain<'i, K: Kind> {
    owner: Owner<'i, K>,
    tok: Token,
    // Start arguments, kept until the chain retires.
    _args: ChainBufs,
    // The latest resume's results only.
    results: ChainBufs,
}

pub enum Started<'i, K: Kind> {
    Done(Status),
    Need(Chain<'i, K>),
}

pub enum Resumed<K: Kind> {
    Need,
    Done(Status, Option<Instance<K>>),
}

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

    /// Resumes the chain with `results`, retaining them until the next resume returns or the chain
    /// retires; the previous step's results are zeroed and freed once this resume returns.
    pub fn resume(&mut self, results: Vec<u8>, lease: &mut OutLease) -> Resumed<K> {
        let mut bufs = ChainBufs::new();
        bufs.push(results);
        self.resume_with(bufs, lease)
    }

    /// [`Self::resume`] with buffer 0 of `results`, such as a pooled block ([`ChainBufs::lend_block`]).
    pub fn resume_with(&mut self, results: ChainBufs, lease: &mut OutLease) -> Resumed<K> {
        let (header, inst, host) = self.parts();
        let Some(resume) = header.entries().2 else {
            self.tok = 0;
            return Resumed::Done(Status::FAULT, None);
        };
        if self.tok == 0 {
            return Resumed::Done(Status::FAULT, None);
        }
        let prior = core::mem::replace(&mut self.results, results);
        let blobs = [self.results.get(0)];
        let call = Call::new(0, &[], &[], &blobs).on(self.tok);
        // SAFETY: `resume` belongs to `header`, `inst` is null or live, `&mut self` grants exclusive token
        // access, start arguments stay in `_args`, and `prior` outlives the poll that replaces its handle.
        let status = unsafe { resume(inst, host, &call, lease.arm()) };
        drop(prior);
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

    /// Cancels the chain explicitly, retiring the token so `Drop` is a no-op.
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
    pub fn describe(&self, host: &'static Host, lease: &mut OutLease) -> Status {
        describe_header(self.header(), host, lease)
    }

    /// Opens an instance of kind `K` with `config` and `flags`. An image of another kind is FAULT and never entered:
    /// the instance it opened would have no handle to close it.
    pub fn open<K: Kind>(
        &self,
        host: &'static Host,
        config: Vec<u8>,
        flags: u32,
        lease: &mut OutLease,
    ) -> OpenAnswer<K> {
        if !self.is::<K>() {
            return OpenAnswer::Done(Status::FAULT, None);
        }
        let Some(open) = self.header().entries().1 else {
            return OpenAnswer::Done(Status::FAULT, None);
        };
        let mut bufs = ChainBufs::new();
        let at = bufs.push(config);
        let head = flags.to_le_bytes();
        let blobs = [bufs.get(at)];
        let call = Call::new(0, &head, &[], &blobs);
        // SAFETY: `open` belongs to `self`, takes null `inst`, and `config` stays in `bufs` until any open chain retires.
        let status = unsafe { open(core::ptr::null(), host, &call, lease.arm()) };
        if status == Status::NEED {
            return match lease.with_answer(chain_token) {
                Some(tok) => OpenAnswer::Chain(Chain {
                    owner: Owner::Image { image: *self, host },
                    tok,
                    _args: bufs,
                    results: ChainBufs::new(),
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

/// Invokes `describe` on a bounds-checked plugin header (admitted or loader-opened).
pub fn describe_header(header: &Plugin, host: &'static Host, lease: &mut OutLease) -> Status {
    match header.entries().0 {
        // SAFETY: `describe` belongs to `header`'s mapped image, ignores `inst`, and borrows `Call::EMPTY`/`lease`.
        Some(describe) => unsafe { describe(core::ptr::null(), host, &Call::EMPTY, lease.arm()) },
        None => Status::FAULT,
    }
}

#[cfg(test)]
#[cfg(not(loom))]
mod call_tests {
    use super::*;
    use core::task::Poll;
    use std::sync::Arc;

    use crate::header::{LinkedPlugin, STAMP_KIND_AT, STAMP_SIZE, StampBytes, plugin};
    use crate::raw::{ChainBytes, HostFns, Out, Str};
    use crate::shim::{self, ChainFut, Image, Opening, Step, TAG_PLANE_FINISH_CLOSED};
    use crate::slots::{ChainBox, ChainRef, Inst, Slots, unpack};
    use crate::vt::{Args, ChainArgs, Table, kind};

    const PLAIN: usize = 0;
    const OPENS: usize = 1;
    const ON: usize = 2;
    const ENDS: usize = 3;
    const STARTS: usize = 4;
    const TAG_ECHO: u16 = 0x0100;

    pub struct Fx;

    std::thread_local! {
        static SESSION_DROPS: Cell<u32> = const { Cell::new(0) };
        static CHAIN_DROPS: Cell<u32> = const { Cell::new(0) };
    }

    pub struct Live(u64);
    impl Drop for Live {
        fn drop(&mut self) {
            SESSION_DROPS.set(SESSION_DROPS.get() + 1);
        }
    }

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

    fn put_empty(out: &mut Out<'_>, tag: u16) -> bool {
        let mut bytes = [0u8; 8];
        bytes[..2].copy_from_slice(&tag.to_ne_bytes());
        out.append(&bytes)
    }

    fn first(args: &Args<'_>) -> Option<u32> {
        Some(u32::from_le_bytes(args.head().get(..4)?.try_into().ok()?))
    }

    impl Image for Fx {
        type Plugin = u64;
        type Session = Live;
        type Reply = u64;
        type Inbox = ();
        const SUPPORTS_FINISH_CLOSED: bool = true;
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
        fn begin<const S: usize>(
            _p: &u64,
            _h: &'static Host,
            args: Args<'_>,
            out: &mut Out<'_>,
        ) -> Result<Live, Status> {
            let n = first(&args).ok_or(Status::FAULT)?;
            if n == u32::MAX {
                assert!(out.append(&[0u8; 16]));
                assert!(put(out, TAG_ECHO, 42));
                assert!(put_empty(out, TAG_PLANE_FINISH_CLOSED));
                out.mark_session_closed();
                return Ok(Live(42));
            }
            if n == u32::MAX - 1 {
                assert!(out.append(&[0u8; 16]));
                assert!(put(out, TAG_ECHO, 99));
                out.mark_session_closed();
                return Ok(Live(99));
            }
            if n == u32::MAX - 2 {
                assert!(out.append(&[0u8; 16]));
                assert!(put(out, TAG_ECHO, 77));
                assert!(put_empty(out, TAG_PLANE_FINISH_CLOSED));
                return Ok(Live(77));
            }
            Ok(Live(u64::from(n)))
        }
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
            if n == u32::MAX {
                if put(out, TAG_ECHO, s.0) && put_empty(out, TAG_PLANE_FINISH_CLOSED) {
                    out.mark_session_closed();
                    return Status::OK;
                }
                return Status::FAULT;
            }
            if n == u32::MAX - 2 {
                if put(out, TAG_ECHO, s.0) && put_empty(out, TAG_PLANE_FINISH_CLOSED) {
                    return Status::OK;
                }
                return Status::FAULT;
            }
            s.0 += u64::from(n);
            if put(out, TAG_ECHO, s.0) {
                Status::OK
            } else {
                Status::FAULT
            }
        }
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

    #[test]
    fn a_resumed_chain_keeps_its_arguments_and_only_its_latest_results() {
        const STEPS: u32 = 64;
        const RESULT: usize = 4 << 10;
        let inst = instance();
        let mut chain = start(&inst, STEPS + 1);
        for step in 0..STEPS {
            let resumed = chain.resume(vec![0xA5; RESULT], &mut lease());
            assert!(matches!(resumed, Resumed::Need), "step {step} parks");
            let ChainBufs { first, rest, .. } = &chain.results;
            let held: usize = first.iter().chain(rest).map(Vec::len).sum();
            assert_eq!(held, RESULT, "step {step} released the one before it");
        }
        let mut out = lease();
        assert!(matches!(
            chain.resume(Vec::new(), &mut out),
            Resumed::Done(Status::OK, None)
        ));
        assert_eq!(echo(&out), Some(5), "the start argument still reads");
    }

    fn drops() -> (u32, u32) {
        (SESSION_DROPS.get(), CHAIN_DROPS.get())
    }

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
            _args: ChainBufs::new(),
            results: ChainBufs::new(),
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
        static SCOPED: RefCell<Vec<(u32, Status)>> = const { RefCell::new(Vec::new()) };
    }

    fn record_scope(owner: u32, cancel: &mut dyn FnMut() -> Status) {
        let status = cancel();
        SCOPED.with_borrow_mut(|seen| seen.push((owner, status)));
    }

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

    #[test]
    fn finish_closed_retires_opener_and_session_without_extra_calls() {
        let inst = Arc::new(opened().with_cancel_scope(9, record_scope));
        let (sessions, chains) = drops();

        // Opener with FINISH_CLOSED: returns (OK, None), strips 16B TOKEN prefix, drops Live immediately.
        let mut out = lease();
        let head = u32::MAX.to_le_bytes();
        let (status, sess) = inst.open_session(OPENS, &Call::new(0, &head, &[], &[]), &mut out);
        assert_eq!(status, Status::OK);
        assert!(sess.is_none(), "FINISH_CLOSED opener returns no session");
        assert_eq!(echo(&out), Some(42), "payload preserved after prefix strip");
        assert!(out.with_answer(has_finish_closed));
        assert_eq!(
            drops(),
            (sessions + 1, chains),
            "Live dropped inside opens_entry"
        );
        assert!(
            SCOPED.with_borrow_mut(core::mem::take).is_empty(),
            "no cancel call issued"
        );

        // Opener omitting TOKEN without FINISH_CLOSED still faults.
        let mut bad_out = lease();
        let bad_head = (u32::MAX - 1).to_le_bytes();
        let (bad_status, bad_sess) =
            inst.open_session(OPENS, &Call::new(0, &bad_head, &[], &[]), &mut bad_out);
        assert_eq!(bad_status, Status::FAULT);
        assert!(bad_sess.is_none());
        assert_eq!(drops(), (sessions + 2, chains));

        // on_session with FINISH_CLOSED drops Live immediately; Session::retire skips cancel on Drop.
        let mut session = open_session(&inst, 7);
        let mut on_out = lease();
        assert_eq!(
            session.call(ON, &Call::new(0, &head, &[], &[]), &mut on_out),
            Status::OK
        );
        assert_eq!(echo(&on_out), Some(7));
        assert!(on_out.with_answer(has_finish_closed));
        assert_eq!(
            drops(),
            (sessions + 3, chains),
            "Live dropped inside on_session_entry"
        );
        session.retire();
        drop(session);
        assert!(
            SCOPED.with_borrow_mut(core::mem::take).is_empty(),
            "retired session does not call cancel on Drop"
        );
    }

    #[test]
    fn fix1_a_block_that_never_grew_leaves_zeroed_past_the_answer() {
        let mut lease = OutLease::clean(vec![0u8; 4 << 10], 64 << 20).expect("a lease");
        assert!(Out::new(lease.arm(), &HOST).append(b"abc"));
        let serial = lease.serial;
        let window = lease.raw.cap();
        ACTIVE.with_borrow_mut(|stack| {
            let at = stack.index_of(serial).expect("the lease");
            let Some(Active {
                buf: ActiveBuffer::Owned(buf),
                ..
            }) = stack.entries[at].as_mut()
            else {
                panic!("an owned block");
            };
            // Raw writes inside the lent window that the entry never reports.
            buf[3..window].fill(0xEE);
        });
        let (buf, len) = lease.into_buf();
        assert_eq!((&buf[..3], len), (&b"abc"[..], 3));
        assert!(
            buf[3..].iter().all(|&byte| byte == 0),
            "every byte past the answer is zero"
        );
    }

    /// A lease too small for a TOKEN record, over a host that never grows it.
    fn tiny() -> OutLease<'static> {
        OutLease::new(vec![0; 8], 8).expect("a free ACTIVE slot")
    }

    #[test]
    fn fix1_a_started_chain_whose_token_does_not_fit_is_dropped() {
        let inst = instance();
        let (sessions, chains) = drops();
        let head = 1u32.to_le_bytes();
        let mut bufs = ChainBufs::new();
        let at = bufs.push(b"chain".to_vec());
        let started = inst.start(
            STARTS,
            bufs,
            |bufs, cross| cross(&Call::new(0, &head, &[], &[bufs.get(at)])),
            &mut tiny(),
        );
        assert!(matches!(started, Started::Done(Status::FAULT)));
        assert_eq!(drops(), (sessions, chains + 1), "no one can cancel it");
    }

    #[test]
    fn fix1_a_resumed_chain_whose_token_does_not_fit_is_dropped() {
        let inst = instance();
        let (sessions, chains) = drops();
        let mut chain = start(&inst, 2);
        assert!(matches!(
            chain.resume(Vec::new(), &mut tiny()),
            Resumed::Done(Status::FAULT, None)
        ));
        assert_eq!(
            drops(),
            (sessions, chains + 1),
            "the host gave up its token"
        );
    }

    #[test]
    fn fix1_an_opened_session_whose_token_does_not_fit_is_dropped() {
        let inst = instance();
        let (sessions, chains) = drops();
        let head = 0u32.to_le_bytes();
        let (status, session) =
            inst.open_session(OPENS, &Call::new(0, &head, &[], &[]), &mut tiny());
        assert_eq!(status, Status::FAULT);
        assert!(session.is_none());
        assert_eq!(drops(), (sessions + 1, chains), "no one can cancel it");
    }

    /// A kind without FINISH_CLOSED whose session method marks its session closed anyway.
    pub struct MarksClosedFx;
    impl Image for MarksClosedFx {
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
            _chain: ChainRef<'_, u64, ()>,
            _results: Option<ChainBytes>,
            _out: &mut Out<'_>,
        ) -> Step {
            Step::Fault
        }
        fn parked(_token: Token, _out: &mut Out<'_>) -> Status {
            Status::FAULT
        }
        fn opened(token: Token, out: &mut Out<'_>) -> Status {
            assert!(put(out, TAG_TOKEN, token));
            Status::OK
        }
        fn begin<const S: usize>(
            _p: &u64,
            _h: &'static Host,
            _args: Args<'_>,
            _out: &mut Out<'_>,
        ) -> Result<Live, Status> {
            Ok(Live(13))
        }
        fn on<const S: usize>(
            _p: &u64,
            _h: &'static Host,
            _s: &mut Live,
            _args: Args<'_>,
            out: &mut Out<'_>,
        ) -> Status {
            out.mark_session_closed();
            Status::OK
        }
    }
    static MARKS_TABLE: Table<MarksClosedFx, 5> = Table::new([
        shim::plain::<MarksClosedFx, PLAIN>(),
        shim::opens::<MarksClosedFx, OPENS>(),
        shim::on_session::<MarksClosedFx, ON>(),
        shim::ends::<MarksClosedFx, ENDS>(),
        shim::starts::<MarksClosedFx, STARTS>(),
    ]);
    static MARKS_STAMP: StampBytes = {
        let mut bytes = [0u8; STAMP_SIZE];
        bytes[STAMP_KIND_AT] = KindCode::Secret as u8;
        StampBytes(bytes)
    };
    static MARKS_PLUGIN: LinkedPlugin =
        plugin::<MarksClosedFx, kind::Secret, 5>(&MARKS_TABLE, &MARKS_STAMP, Str::EMPTY);

    #[test]
    fn fix1_a_kind_without_finish_closed_keeps_a_session_it_marked() {
        let image = Admitted::linked(&MARKS_PLUGIN).expect("the fixture header is whole");
        let OpenAnswer::Done(Status::OK, Some(inst)) =
            image.open::<kind::Secret>(&HOST, Vec::new(), 0, &mut lease())
        else {
            panic!("the fixture opens");
        };
        let inst = Arc::new(inst);
        let (sessions, chains) = drops();
        let (status, session) = inst.open_session(OPENS, &Call::EMPTY, &mut lease());
        assert_eq!(status, Status::OK);
        let mut session = session.expect("OK with a leading session token");
        for _ in 0..2 {
            assert_eq!(
                session.call(ON, &Call::EMPTY, &mut lease()),
                Status::OK,
                "the host still holds this session's token"
            );
        }
        assert_eq!(drops(), (sessions, chains));
        drop(session);
        assert_eq!(drops(), (sessions + 1, chains), "its own cancel drops it");
    }

    pub struct LeakOpenerFx;
    impl Image for LeakOpenerFx {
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
            _chain: ChainRef<'_, u64, ()>,
            _results: Option<ChainBytes>,
            _out: &mut Out<'_>,
        ) -> Step {
            Step::Fault
        }
        fn parked(_token: Token, _out: &mut Out<'_>) -> Status {
            Status::FAULT
        }
        fn opened(token: Token, out: &mut Out<'_>) -> Status {
            // Simulates a raw/C opener emitting BOTH a leading session TOKEN and FINISH_CLOSED.
            assert!(put(out, TAG_TOKEN, token));
            assert!(put_empty(out, TAG_PLANE_FINISH_CLOSED));
            Status::OK
        }
        fn begin<const S: usize>(
            _p: &u64,
            _h: &'static Host,
            _args: Args<'_>,
            _out: &mut Out<'_>,
        ) -> Result<Live, Status> {
            Ok(Live(11))
        }
    }
    static LEAK_TABLE: Table<LeakOpenerFx, 5> = Table::new([
        shim::plain::<LeakOpenerFx, PLAIN>(),
        shim::opens::<LeakOpenerFx, OPENS>(),
        shim::on_session::<LeakOpenerFx, ON>(),
        shim::ends::<LeakOpenerFx, ENDS>(),
        shim::starts::<LeakOpenerFx, STARTS>(),
    ]);
    static LEAK_PLUGIN: LinkedPlugin =
        plugin::<LeakOpenerFx, kind::Plane, 5>(&LEAK_TABLE, &STAMP, Str::EMPTY);

    #[test]
    fn finish_closed_raw_writer_and_auto_retire_prevent_leaks_and_spurious_cancel() {
        let inst = Arc::new(opened().with_cancel_scope(11, record_scope));
        let (sessions, chains) = drops();

        // Raw writer omitting `out.mark_session_closed()` in opens_entry still retires cleanly.
        let raw_head = (u32::MAX - 2).to_le_bytes();
        let mut out = lease();
        let (status, sess) = inst.open_session(OPENS, &Call::new(0, &raw_head, &[], &[]), &mut out);
        assert_eq!(status, Status::OK);
        assert!(sess.is_none());
        assert_eq!(echo(&out), Some(77));
        assert_eq!(drops(), (sessions + 1, chains));
        assert!(SCOPED.with_borrow_mut(core::mem::take).is_empty());

        // Raw writer omitting `out.mark_session_closed()` in on_session_entry still removes the slot,
        // and `Session::call` auto-retires `tok = 0` so Drop never issues a spurious cancel even if
        // the host rejects the answer later without calling `session.retire()`.
        let mut session = open_session(&inst, 5);
        let mut on_out = lease();
        assert_eq!(
            session.call(ON, &Call::new(0, &raw_head, &[], &[]), &mut on_out),
            Status::OK
        );
        assert!(session.is_retired());
        assert_eq!(drops(), (sessions + 2, chains));
        // Subsequent calls on an auto-retired session fault without hitting FFI.
        let mut again = lease();
        assert_eq!(session.call(ON, &Call::EMPTY, &mut again), Status::FAULT);
        drop(session);
        assert!(
            SCOPED.with_borrow_mut(core::mem::take).is_empty(),
            "auto-retired session must not issue cancel on Drop"
        );

        // `Instance::retired_session()` is already retired: Drop is a no-op and calls fault.
        let mut retired = inst.retired_session();
        assert!(retired.is_retired());
        let mut r_out = lease();
        assert_eq!(retired.call(ON, &Call::EMPTY, &mut r_out), Status::FAULT);
        assert_eq!(retired.end(ENDS, &Call::EMPTY, &mut r_out), Status::FAULT);
        assert!(SCOPED.with_borrow_mut(core::mem::take).is_empty());

        // Raw/C opener emitting BOTH leading TOKEN and FINISH_CLOSED must fault and cancel the slot.
        let leak_image = Admitted::linked(&LEAK_PLUGIN).expect("leak fixture header");
        let mut open_out = lease();
        let OpenAnswer::Done(Status::OK, Some(leak_inst)) =
            leak_image.open::<kind::Plane>(&HOST, Vec::new(), 0, &mut open_out)
        else {
            panic!("leak fixture opens");
        };
        drop(open_out);
        let leak_inst = Arc::new(leak_inst.with_cancel_scope(12, record_scope));
        let mut leak_out = lease();
        let (leak_status, leak_sess) = leak_inst.open_session(OPENS, &Call::EMPTY, &mut leak_out);
        assert_eq!(leak_status, Status::FAULT);
        assert!(leak_sess.is_none());
        assert_eq!(
            drops(),
            (sessions + 3, chains),
            "conflicting TOKEN + FINISH_CLOSED opener must cancel its slot immediately"
        );
        assert_eq!(
            SCOPED.with_borrow_mut(core::mem::take),
            [(12, Status::OK)],
            "cleanup cancel runs through cancel_scope"
        );
    }
}
