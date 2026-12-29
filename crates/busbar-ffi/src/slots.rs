// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Generation-checked concurrent slot table (`Slots`), plugin `Inst`, and boxed async chains (`ChainBox`).

use core::cell::{Cell, UnsafeCell};
use core::ffi::c_void;
use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::sync::OnceLock;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(not(loom))]
use std::sync::atomic::Ordering;
#[cfg(all(not(loom), not(test)))]
use std::sync::atomic::{AtomicU32, AtomicU64};
// Test builds count slot-table RMWs; non-test builds use std atomics directly.
#[cfg(all(not(loom), test))]
use counting::{AtomicU32, AtomicU64};

use crate::raw::{ChainId, CurrentGuard, TOKEN_SESSION, Token};

// Page `p` holds `32 << p` slots allocated on first use.
const PAGES: usize = 27;
const SLOT_CAPACITY: u32 = (32 * ((1u64 << PAGES) - 1)) as u32;
// Non-zero 31-bit generation counter (wraps to 1).
const GEN_MAX: u32 = 0x7FFF_FFFF;
const INDEX_MASK: u64 = 0xFFFF_FFFF;

// Aligned to 128 bytes to prevent false sharing across cache-line pairs; `state = (gen << 1) | occupied`.
#[repr(C, align(128))]
struct Slot<T> {
    state: AtomicU32,
    next: AtomicU32,
    value: UnsafeCell<Option<T>>,
}

#[cfg(all(test, feature = "host", not(loom)))]
mod close_parked_host {
    #![forbid(unsafe_code)]

    use super::{ChainBox, ChainRef, Inst, Slots};
    use crate::header::{LinkedPlugin, STAMP_KIND_AT, STAMP_SIZE, StampBytes, plugin};
    use crate::host::{ChainBufs, OpenAnswer, OutLease, Started};
    use crate::image::Admitted;
    use crate::raw::{Bytes, ChainBytes, Host, HostFns, KindCode, Out, Status, Str, Token};
    use crate::shim::{ChainFut, Image, Opening, Step};
    use crate::vt::{Call, ChainArgs, Table, kind};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    static SAW_ALIVE: AtomicBool = AtomicBool::new(false);
    static FUTURE_DROPS: AtomicUsize = AtomicUsize::new(0);
    static PLUGIN_DROPS: AtomicUsize = AtomicUsize::new(0);
    static PARKED: AtomicUsize = AtomicUsize::new(0);
    static GLOBAL: Slots<ChainBox<(), ()>> = Slots::new();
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

    pub struct BorrowedPlugin {
        alive: AtomicBool,
    }

    impl Drop for BorrowedPlugin {
        fn drop(&mut self) {
            self.alive.store(false, Ordering::SeqCst);
            PLUGIN_DROPS.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct Parked<'p>(&'p BorrowedPlugin);

    impl Drop for Parked<'_> {
        fn drop(&mut self) {
            SAW_ALIVE.store(self.0.alive.load(Ordering::SeqCst), Ordering::SeqCst);
            FUTURE_DROPS.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub struct Fixture;

    fn record(out: &mut Out<'_>, tag: u16, value: u64) -> bool {
        let mut bytes = [0u8; 16];
        bytes[..2].copy_from_slice(&tag.to_ne_bytes());
        bytes[4..8].copy_from_slice(&8u32.to_ne_bytes());
        bytes[8..].copy_from_slice(&value.to_le_bytes());
        out.append(&bytes)
    }

    impl Image for Fixture {
        type Plugin = BorrowedPlugin;
        type Session = ();
        type Reply = ();
        type Inbox = ();

        fn global() -> &'static Slots<ChainBox<(), ()>> {
            &GLOBAL
        }

        fn describe(_host: &'static Host, _out: &mut Out<'_>) -> Status {
            Status::OK
        }

        fn open(
            _host: &'static Host,
            _config: Bytes<'_>,
            _chained: ChainBytes,
            _flags: u32,
            out: &mut Out<'_>,
        ) -> Opening<(), ()> {
            let address = Box::new(Inst::<BorrowedPlugin, (), (), ()>::new(BorrowedPlugin {
                alive: AtomicBool::new(true),
            }))
            .into_instance();
            assert!(record(out, 0x0009, address), "INSTANCE record fits");
            Opening::Done(Status::OK)
        }

        fn poll(
            mut chain: ChainRef<'_, (), ()>,
            _results: Option<ChainBytes>,
            _out: &mut Out<'_>,
        ) -> Step {
            assert!(chain.poll().is_pending());
            Step::Need
        }

        fn parked(token: Token, out: &mut Out<'_>) -> Status {
            PARKED.fetch_add(1, Ordering::SeqCst);
            assert!(record(out, 0x0003, token), "TOKEN record fits");
            Status::NEED
        }

        fn opened(_token: Token, _out: &mut Out<'_>) -> Status {
            Status::OK
        }
        fn start<'i, const S: usize>(
            plugin: &'i BorrowedPlugin,
            _host: &'static Host,
            _args: ChainArgs<'_>,
        ) -> Option<(ChainFut<'i, ()>, ())> {
            let parked = Parked(plugin);
            Some((
                Box::pin(async move {
                    let _keep = &parked;
                    core::future::pending::<()>().await;
                }),
                (),
            ))
        }
    }

    static VT: Table<Fixture, 1> = Table::new([crate::shim::starts::<Fixture, 0>()]);
    static STAMP: StampBytes = {
        let mut bytes = [0u8; STAMP_SIZE];
        bytes[STAMP_KIND_AT] = KindCode::Secret as u8;
        StampBytes(bytes)
    };
    static PLUGIN: LinkedPlugin = plugin::<Fixture, kind::Secret, 1>(&VT, &STAMP, Str::EMPTY);

    #[test]
    fn a_parked_chain_drops_before_its_plugin_through_host() {
        let image = Admitted::linked(&PLUGIN).expect("fixture header");
        let instance = {
            let mut lease = OutLease::new(vec![0; 64], 64).expect("open lease");
            let OpenAnswer::Done(Status::OK, Some(instance)) =
                image.open::<kind::Secret>(&HOST, Vec::new(), 0, &mut lease)
            else {
                panic!("fixture opens a real instance");
            };
            instance
        };
        {
            let mut lease = OutLease::new(vec![0; 64], 64).expect("start lease");
            let Started::Need(chain) = instance.start(
                0,
                ChainBufs::new(),
                |_, cross| cross(&Call::new(0, &[], &[], &[Bytes::EMPTY])),
                &mut lease,
            ) else {
                panic!("the real start shim parks the pending future");
            };
            assert_ne!(chain.token(), 0);
            // Keep the future in the real instance's chain table until close. Only the host handle is
            // forgotten; its buffers are empty. Dropping it would cancel before instance teardown.
            core::mem::forget(chain);
        }
        assert_eq!(
            PARKED.load(Ordering::SeqCst),
            1,
            "table insertion succeeded"
        );
        assert_eq!(FUTURE_DROPS.load(Ordering::SeqCst), 0);
        assert_eq!(PLUGIN_DROPS.load(Ordering::SeqCst), 0);
        drop(instance);
        assert!(SAW_ALIVE.load(Ordering::SeqCst));
        assert_eq!(FUTURE_DROPS.load(Ordering::SeqCst), 1);
        assert_eq!(PLUGIN_DROPS.load(Ordering::SeqCst), 1);
    }
}

impl<T> Slot<T> {
    fn new() -> Self {
        Slot {
            state: AtomicU32::new(1 << 1),
            next: AtomicU32::new(0),
            value: UnsafeCell::new(None),
        }
    }
}

// ABA-tagged Treiber stack head: `(tag << 32) | (index + 1)`, 0 = empty.
#[repr(align(128))]
struct FreeHead(AtomicU64);

#[cfg(not(loom))]
const FREE_SHARDS: usize = 16;
#[cfg(loom)]
const FREE_SHARDS: usize = 1;

#[cfg(not(loom))]
fn free_shard_idx() -> usize {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    std::thread_local! {
        static SHARD: usize = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) & (FREE_SHARDS - 1);
    }
    // A slot freed while this thread's locals are being destroyed still goes back to a list; any shard serves.
    SHARD.try_with(|&i| i).unwrap_or(0)
}

#[cfg(loom)]
fn free_shard_idx() -> usize {
    0
}

/// Concurrent, generation-checked slot table backed by fixed-address pages and sharded Treiber free lists.
pub struct Slots<T> {
    pages: [OnceLock<Box<[Slot<T>]>>; PAGES],
    fresh: AtomicU32,
    free: [FreeHead; FREE_SHARDS],
    // Supplies loom with the happens-before edge that `OnceLock` provides natively.
    #[cfg(loom)]
    page_edge: loom::sync::Mutex<()>,
}

// SAFETY: slot values are accessed exclusively by the thread that popped the slot (before Release
// of `state`) or by a caller holding exclusive table/slot/token authority; stale tokens never match.
unsafe impl<T: Send> Sync for Slots<T> {}

const fn page_of(index: u32) -> (usize, usize) {
    let q = (index as u64) / 32 + 1;
    let page = 63 - q.leading_zeros() as u64;
    let base = 32 * ((1u64 << page) - 1);
    (page as usize, (index as u64 - base) as usize)
}

const fn next_generation(generation: u32) -> u32 {
    if generation >= GEN_MAX {
        1
    } else {
        generation + 1
    }
}

impl<T: Send> Slots<T> {
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Slots {
            pages: [const { OnceLock::new() }; PAGES],
            fresh: AtomicU32::new(0),
            free: [const { FreeHead(AtomicU64::new(0)) }; FREE_SHARDS],
        }
    }
    #[cfg(loom)]
    pub fn new() -> Self {
        Slots {
            pages: [const { OnceLock::new() }; PAGES],
            fresh: AtomicU32::new(0),
            free: [FreeHead(AtomicU64::new(0))],
            page_edge: loom::sync::Mutex::new(()),
        }
    }

    fn slot(&self, index: u32) -> Option<&Slot<T>> {
        let (page, offset) = page_of(index);
        self.pages.get(page)?.get()?.get(offset)
    }

    fn slot_or_alloc(&self, index: u32) -> Option<&Slot<T>> {
        let (page, offset) = page_of(index);
        #[cfg(loom)]
        let _page_edge = self.page_edge.lock().ok();
        let slots = self
            .pages
            .get(page)?
            .get_or_init(|| (0..(32usize << page)).map(|_| Slot::new()).collect());
        slots.get(offset)
    }

    fn pop_from(&self, shard: usize) -> Option<u32> {
        let head_cell = &self.free[shard].0;
        loop {
            let head = head_cell.load(Ordering::Acquire);
            let top = (head & INDEX_MASK) as u32;
            if top == 0 {
                return None;
            }
            let next = self.slot(top - 1)?.next.load(Ordering::Relaxed);
            let tag = (head >> 32).wrapping_add(1);
            let new = (tag << 32) | u64::from(next);
            if head_cell
                .compare_exchange_weak(head, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(top - 1);
            }
        }
    }

    fn pop(&self) -> Option<u32> {
        let start = free_shard_idx();
        for step in 0..FREE_SHARDS {
            let shard = (start + step) & (FREE_SHARDS - 1);
            if let Some(index) = self.pop_from(shard) {
                return Some(index);
            }
        }
        None
    }

    fn push(&self, index: u32) {
        let Some(slot) = self.slot(index) else {
            return;
        };
        let head_cell = &self.free[free_shard_idx()].0;
        loop {
            let head = head_cell.load(Ordering::Acquire);
            slot.next
                .store((head & INDEX_MASK) as u32, Ordering::Relaxed);
            let new = (head & !INDEX_MASK) | (u64::from(index) + 1);
            if head_cell
                .compare_exchange_weak(head, new, Ordering::Release, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }

    fn claim_fresh(&self) -> Option<u32> {
        self.fresh
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |index| {
                (index < SLOT_CAPACITY).then(|| index + 1)
            })
            .ok()
    }

    /// Insert a value and return its sole mutation authority. Dropping the handle retires its slot;
    /// forgetting it leaves the value occupied until exclusive table access or table destruction.
    pub fn insert(&self, v: T) -> Option<OwnedSlot<'_, T>> {
        self.insert_raw(v).map(|identity| OwnedSlot {
            table: self,
            identity: Some(identity),
            not_sync: PhantomData,
        })
    }

    /// Read a numeric identity while exclusively borrowing the entire table.
    /// An existing usable handle prevents acquiring this borrow.
    pub fn get_mut(&mut self, index: u32, generation: u32) -> Option<&mut T> {
        self.get_mut_raw(index, generation)
    }

    /// Retire a numeric identity while exclusively borrowing the entire table.
    /// Saved numbers cannot authorize mutation through a shared table.
    ///
    /// ```compile_fail,E0596
    /// use busbar_ffi::Slots;
    /// let slots = Slots::<String>::new();
    /// let shared = &slots;
    /// shared.remove(0, 1); // E0596: a shared reference is not removal authority.
    /// ```
    /// ```no_run
    /// use busbar_ffi::Slots;
    /// let mut slots = Slots::<String>::new();
    /// let exclusive = &mut slots;
    /// exclusive.remove(0, 1);
    /// ```
    ///
    /// Concurrent removals from a shared `Arc<Slots>` must not typecheck:
    ///
    /// ```compile_fail,E0596
    /// use busbar_ffi::Slots;
    /// use std::sync::Arc;
    /// let slots = Arc::new(Slots::<String>::new());
    /// let owned = slots.insert("first".into()).unwrap();
    /// let (index, generation) = owned.identity().unwrap();
    /// core::mem::forget(owned);
    /// std::thread::scope(|scope| {
    ///     for _ in 0..2 {
    ///         let slots = Arc::clone(&slots);
    ///         scope.spawn(move || drop(slots.remove(index, generation))); // E0596
    ///     }
    /// });
    /// ```
    /// ```no_run
    /// use busbar_ffi::Slots;
    /// use std::sync::Arc;
    /// let slots = Arc::new(Slots::<String>::new());
    /// let owned = slots.insert("first".into()).unwrap();
    /// let (index, generation) = owned.identity().unwrap();
    /// core::mem::forget(owned);
    /// std::thread::scope(|scope| {
    ///     for _ in 0..2 {
    ///         let slots = Arc::clone(&slots);
    ///         scope.spawn(move || drop(slots.count_live()));
    ///     }
    /// });
    /// let _ = (index, generation);
    /// ```
    pub fn remove(&mut self, index: u32, generation: u32) -> Option<T> {
        self.remove_raw(index, generation)
    }

    pub(crate) fn insert_raw(&self, v: T) -> Option<(u32, u32)> {
        let index = match self.pop() {
            Some(index) => index,
            None => self.claim_fresh()?,
        };
        let slot = self.slot_or_alloc(index)?;
        let generation = slot.state.load(Ordering::Relaxed) >> 1;
        // SAFETY: `index` was exclusively popped or freshly claimed; `occupied` stays 0 until Release below.
        unsafe { *slot.value.get() = Some(v) };
        slot.state.store((generation << 1) | 1, Ordering::Release);
        Some((index, generation))
    }

    // Crate-private: caller must hold exclusive table, OwnedSlot, or per-token authority.
    #[allow(clippy::mut_from_ref)] // exclusive access is enforced by the crate-private callers
    pub(crate) fn get_mut_raw(&self, index: u32, generation: u32) -> Option<&mut T> {
        let slot = self.slot(index)?;
        if slot.state.load(Ordering::Acquire) != (generation << 1) | 1 {
            return None;
        }
        // SAFETY: generation matched after Acquire and the caller holds exclusive slot authority.
        let value = unsafe { &mut *slot.value.get() };
        value.as_mut()
    }

    // Crate-private: caller must hold exclusive table, OwnedSlot, or per-token authority.
    pub(crate) fn remove_raw(&self, index: u32, generation: u32) -> Option<T> {
        let slot = self.slot(index)?;
        if slot.state.load(Ordering::Acquire) != (generation << 1) | 1 {
            return None;
        }
        // SAFETY: generation matched after Acquire and the caller holds exclusive slot authority.
        let value = unsafe { (*slot.value.get()).take() };
        slot.state
            .store(next_generation(generation) << 1, Ordering::Release);
        self.push(index);
        value
    }

    /// Scans all allocated pages and returns the number of live slots.
    pub fn count_live(&self) -> u32 {
        let mut live = 0;
        for page in &self.pages {
            if let Some(slots) = page.get() {
                for slot in slots.iter() {
                    live += slot.state.load(Ordering::Acquire) & 1;
                }
            }
        }
        live
    }

    #[cfg(all(test, not(loom)))]
    fn force_generation(&self, index: u32, generation: u32) -> bool {
        let Some(slot) = self.slot(index) else {
            return false;
        };
        if generation == 0 || generation > GEN_MAX || slot.state.load(Ordering::Acquire) & 1 != 0 {
            return false;
        }
        slot.state.store(generation << 1, Ordering::Release);
        true
    }
}

impl<T: Send> Default for Slots<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Unique authority over one occupant, tied to its originating table. It is Send for Send values,
/// but never Sync: sharing a handle cannot expose a Send-only value. Numeric identity is observation,
/// not ownership. No public constructor or Clone/Copy implementation can duplicate this authority.
///
/// ```compile_fail,E0382
/// use busbar_ffi::Slots;
/// let slots = Slots::new();
/// let owned = slots.insert(7).unwrap();
/// let moved = owned;
/// owned.take(); // E0382: authority moved to `moved`.
/// ```
/// ```no_run
/// use busbar_ffi::Slots;
/// let slots = Slots::new();
/// let owned = slots.insert(7).unwrap();
/// let moved = owned;
/// moved.take();
/// ```
/// ```compile_fail,E0277
/// use busbar_ffi::Slots;
/// fn require_sync<T: Sync>(_: &T) {}
/// let slots = Slots::new();
/// let owned = slots.insert(7).unwrap();
/// require_sync(&owned); // E0277: OwnedSlot cannot be shared between threads.
/// ```
/// ```no_run
/// use busbar_ffi::Slots;
/// fn require_send<T: Send>(_: T) {}
/// let slots = Slots::new();
/// let owned = slots.insert(7).unwrap();
/// require_send(owned);
/// ```
/// ```compile_fail,E0451
/// use busbar_ffi::{OwnedSlot, Slots};
/// use core::marker::PhantomData;
/// let slots = Slots::<u32>::new();
/// let forged = OwnedSlot { table: &slots, identity: Some((0, 1)), not_sync: PhantomData };
/// ```
/// ```no_run
/// use busbar_ffi::{OwnedSlot, Slots};
/// use core::marker::PhantomData;
/// let slots = Slots::<u32>::new();
/// let owned: OwnedSlot<'_, u32> = slots.insert(7).unwrap();
/// let marker: PhantomData<u32> = PhantomData;
/// ```
pub struct OwnedSlot<'t, T: Send> {
    table: &'t Slots<T>,
    identity: Option<(u32, u32)>,
    not_sync: PhantomData<Cell<T>>,
}

impl<T: Send> OwnedSlot<'_, T> {
    /// Observed numeric identity; None after a successful take_if. It never restores authority.
    pub fn identity(&self) -> Option<(u32, u32)> {
        self.identity
    }

    /// Borrow the occupant only for this exclusive handle borrow.
    ///
    /// ```compile_fail,E0499
    /// use busbar_ffi::Slots;
    /// let slots = Slots::new();
    /// let mut owned = slots.insert(7).unwrap();
    /// let value = owned.get_mut().unwrap();
    /// owned.get_mut(); // E0499: the first borrow is still used below.
    /// *value = 8;
    /// ```
    /// ```no_run
    /// use busbar_ffi::Slots;
    /// let slots = Slots::new();
    /// let mut owned = slots.insert(7).unwrap();
    /// let value = owned.get_mut().unwrap();
    /// *value = 8;
    /// owned.get_mut();
    /// ```
    /// ```compile_fail,E0505
    /// use busbar_ffi::Slots;
    /// let slots = Slots::new();
    /// let mut owned = slots.insert(7).unwrap();
    /// let value = owned.get_mut().unwrap();
    /// core::mem::forget(owned); // E0505: cannot forget authority while its borrow remains usable.
    /// *value = 8;
    /// ```
    /// ```no_run
    /// use busbar_ffi::Slots;
    /// let slots = Slots::new();
    /// let mut owned = slots.insert(7).unwrap();
    /// let value = owned.get_mut().unwrap();
    /// *value = 8;
    /// core::mem::forget(owned);
    /// ```
    /// ```compile_fail,E0505
    /// use busbar_ffi::Slots;
    /// let slots = Slots::new();
    /// let mut owned = slots.insert(7).unwrap();
    /// drop(slots); // E0505: the table cannot die before its handle.
    /// owned.get_mut();
    /// ```
    /// ```no_run
    /// use busbar_ffi::Slots;
    /// let slots = Slots::new();
    /// let mut owned = slots.insert(7).unwrap();
    /// owned.get_mut();
    /// drop(owned);
    /// drop(slots);
    /// ```
    pub fn get_mut(&mut self) -> Option<&mut T> {
        let (_, generation) = self.identity?;
        self.get_if(generation)
    }

    fn get_if(&mut self, generation: u32) -> Option<&mut T> {
        let (index, _) = self.identity?;
        self.table.get_mut_raw(index, generation)
    }

    pub fn take_if(&mut self, generation: u32) -> Option<T> {
        let (index, _) = self.identity?;
        let value = self.table.remove_raw(index, generation)?;
        self.identity = None;
        Some(value)
    }

    pub fn take(mut self) -> Option<T> {
        let (index, generation) = self.identity.take()?;
        self.table.remove_raw(index, generation)
    }
}

impl<T: Send> Drop for OwnedSlot<'_, T> {
    fn drop(&mut self) {
        if let Some((index, generation)) = self.identity.take() {
            drop(self.table.remove_raw(index, generation));
        }
    }
}

/// Packs `(session, index, generation)` into a 64-bit token.
pub const fn pack(session: bool, index: u32, generation: u32) -> Token {
    let space = if session { TOKEN_SESSION } else { 0 };
    space | (((generation & GEN_MAX) as u64) << 32) | index as u64
}

/// Unpacks a token into `(session, index, generation)`.
pub const fn unpack(t: Token) -> (bool, u32, u32) {
    (
        t & TOKEN_SESSION != 0,
        t as u32,
        ((t >> 32) as u32) & GEN_MAX,
    )
}

static NEXT_INST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Plugin instance state. Field drop order is load-bearing: `chains` (which borrow `plugin`) must drop before `owned`.
pub struct Inst<P, S, R, X> {
    serial: u64,
    chains: Slots<ChainBox<R, X>>,
    owned: Owned<P, S>,
}

// Sessions drop before `plugin`.
struct Owned<P, S> {
    sessions: Slots<S>,
    plugin: P,
}

impl<P, S: Send, R, X: Send> Inst<P, S, R, X> {
    pub fn new(plugin: P) -> Self {
        Inst {
            serial: NEXT_INST.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            chains: Slots::new(),
            owned: Owned {
                sessions: Slots::new(),
                plugin,
            },
        }
    }
    pub fn plugin(&self) -> &P {
        &self.owned.plugin
    }
    pub fn serial(&self) -> u64 {
        self.serial
    }
    pub fn sessions(&self) -> &Slots<S> {
        &self.owned.sessions
    }
    /// Boxes the instance and exposes its provenance as an opaque u64 address for `INSTANCE` records.
    pub fn into_instance(self: Box<Self>) -> u64 {
        Box::into_raw(self).expose_provenance() as u64
    }
    pub(crate) fn chains(&self) -> &Slots<ChainBox<R, X>> {
        &self.chains
    }
}

/// Drops `chains` and `owned` in place separately before freeing the `Box` so parked chain
/// destructors reading `plugin` are not invalidated by a whole-struct unique retag.
///
/// # Safety
/// `inst` must be a live, uniquely owned `Box<Inst<P, S, R, X>>` from `into_instance`, with all
/// external entries ended and never accessed or dropped again.
pub(crate) unsafe fn drop_inst<P, S, R, X>(inst: *const c_void) {
    let p = inst.cast::<Inst<P, S, R, X>>().cast_mut();
    let base = p.cast::<u8>();
    let chains = base
        .wrapping_add(core::mem::offset_of!(Inst<P, S, R, X>, chains))
        .cast::<Slots<ChainBox<R, X>>>();
    let owned = base
        .wrapping_add(core::mem::offset_of!(Inst<P, S, R, X>, owned))
        .cast::<Owned<P, S>>();
    let chains = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `chains` is a valid initialized field of the uniquely owned `Inst`, dropped once first.
        unsafe { core::ptr::drop_in_place(chains) }
    }));
    let owned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `owned` is dropped once after all chain futures borrowing `plugin` have been dropped.
        unsafe { core::ptr::drop_in_place(owned) }
    }));
    // SAFETY: frees the original `Box<Inst>` allocation with matching layout without double-dropping fields.
    drop(unsafe { Box::from_raw(p.cast::<core::mem::MaybeUninit<Inst<P, S, R, X>>>()) });
    // Only now, so a destructor's panic never leaks the allocation.
    if let Err(payload) = chains.and(owned) {
        std::panic::resume_unwind(payload);
    }
}

/// Boxed async chain future paired with its `ChainId` and adapter state.
pub struct ChainBox<R, X> {
    fut: Pin<Box<dyn Future<Output = R> + Send + 'static>>,
    id: ChainId,
    /// 0 until the first resume, then one more at each: it bounds which results a `ChainBytes` may still read.
    step: u64,
    extra: X,
}

impl<R, X> ChainBox<R, X> {
    pub(crate) fn new(
        fut: Pin<Box<dyn Future<Output = R> + Send + 'static>>,
        id: ChainId,
        extra: X,
    ) -> Self {
        ChainBox {
            fut,
            id,
            step: 0,
            extra,
        }
    }
    /// Begins the step of one resume and returns its number.
    pub(crate) fn next_step(&mut self) -> u64 {
        self.step += 1;
        self.step
    }
    pub(crate) fn id(&self) -> &ChainId {
        &self.id
    }
}

/// Erases a chain future's `'i` plugin borrow for storage inside that same `Inst::chains`.
pub(crate) fn tie<'i, R>(
    fut: Pin<Box<dyn Future<Output = R> + Send + 'i>>,
) -> Pin<Box<dyn Future<Output = R> + Send + 'static>> {
    // SAFETY: only the lifetime bound changes; the future is stored solely in the borrowed instance's
    // private `chains` table (dropped before `plugin`) or dropped before the shim returns.
    unsafe {
        core::mem::transmute::<
            Pin<Box<dyn Future<Output = R> + Send + 'i>>,
            Pin<Box<dyn Future<Output = R> + Send + 'static>>,
        >(fut)
    }
}

/// Mutable adapter view over a parked chain; polls with `CURRENT` set without exposing the box.
pub struct ChainRef<'c, R, X> {
    cb: &'c mut ChainBox<R, X>,
}

impl<'c, R, X> ChainRef<'c, R, X> {
    pub(crate) fn new(cb: &'c mut ChainBox<R, X>) -> Self {
        ChainRef { cb }
    }
    pub fn poll(&mut self) -> Poll<R> {
        let _current = CurrentGuard::enter(self.cb.id, self.cb.step);
        let mut cx = Context::from_waker(Waker::noop());
        self.cb.fut.as_mut().poll(&mut cx)
    }
    pub fn extra(&mut self) -> &mut X {
        &mut self.cb.extra
    }
}

// Test-only atomic wrappers counting landed RMW operations on the current thread.
#[cfg(all(test, not(loom)))]
pub(crate) mod counting {
    use core::cell::Cell;
    use std::sync::atomic::{self, Ordering};

    std::thread_local! {
        static RMW: Cell<u64> = const { Cell::new(0) };
    }

    pub(crate) fn rmw() -> u64 {
        RMW.get()
    }

    fn landed() {
        RMW.set(RMW.get() + 1);
    }

    pub(crate) struct AtomicU32(atomic::AtomicU32);

    impl AtomicU32 {
        pub(crate) const fn new(v: u32) -> Self {
            AtomicU32(atomic::AtomicU32::new(v))
        }
        pub(crate) fn load(&self, order: Ordering) -> u32 {
            self.0.load(order)
        }
        pub(crate) fn store(&self, v: u32, order: Ordering) {
            self.0.store(v, order);
        }
        pub(crate) fn fetch_update(
            &self,
            set_order: Ordering,
            fetch_order: Ordering,
            f: impl FnMut(u32) -> Option<u32>,
        ) -> Result<u32, u32> {
            let result = self.0.fetch_update(set_order, fetch_order, f);
            if result.is_ok() {
                landed();
            }
            result
        }
    }

    pub(crate) struct AtomicU64(atomic::AtomicU64);

    impl AtomicU64 {
        pub(crate) const fn new(v: u64) -> Self {
            AtomicU64(atomic::AtomicU64::new(v))
        }
        pub(crate) fn load(&self, order: Ordering) -> u64 {
            self.0.load(order)
        }
        pub(crate) fn compare_exchange_weak(
            &self,
            current: u64,
            new: u64,
            success: Ordering,
            failure: Ordering,
        ) -> Result<u64, u64> {
            let swapped = self.0.compare_exchange_weak(current, new, success, failure);
            if swapped.is_ok() {
                landed();
            }
            swapped
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::raw::{Bytes, ChainBytes};
    use std::sync::atomic::AtomicBool;

    #[test]
    fn fresh_exhaustion_is_terminal_and_free_slots_remain_reusable() {
        let slots = Slots::new();
        let original = slots.insert("original").expect("insert");
        let (index, generation) = original.identity().expect("live");
        slots.fresh.store(SLOT_CAPACITY - 1, Ordering::Relaxed);
        assert_eq!(slots.claim_fresh(), Some(SLOT_CAPACITY - 1));
        for _ in 0..3 {
            assert_eq!(slots.claim_fresh(), None, "fresh exhaustion is permanent");
            assert_eq!(slots.fresh.load(Ordering::Relaxed), SLOT_CAPACITY);
        }
        assert_eq!(slots.count_live(), 1);
        assert_eq!(original.take(), Some("original"));
        let reused_slot = slots.insert("reused").expect("free-list reuse");
        let (reused, next) = reused_slot.identity().expect("live");
        assert_eq!(reused, index);
        assert_ne!(next, generation);
        assert_eq!(slots.fresh.load(Ordering::Relaxed), SLOT_CAPACITY);
        assert_eq!(reused_slot.take(), Some("reused"));
    }

    #[test]
    fn unique_handles_move_send_only_values_between_threads() {
        let slots = Slots::new();
        let mut first = slots.insert(Cell::new(1u32)).expect("insert");
        let mut second = slots.insert(Cell::new(2u32)).expect("insert");
        assert_ne!(first.identity().unwrap().0, second.identity().unwrap().0);
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                first.get_mut().expect("live").set(11);
                first.take().expect("take").get()
            });
            second.get_mut().expect("live").set(22);
            assert_eq!(worker.join().expect("worker"), 11);
            assert_eq!(second.take().expect("take").get(), 22);
        });
        assert_eq!(slots.count_live(), 0);

        static GLOBAL: Slots<Cell<u32>> = Slots::new();
        let mut owned = GLOBAL.insert(Cell::new(3)).expect("static insert");
        std::thread::scope(|scope| {
            scope.spawn(move || owned.get_mut().expect("static live").set(4));
        });
        assert_eq!(
            GLOBAL.count_live(),
            0,
            "thread drops its unique static handle"
        );
    }

    struct Counted<'a> {
        value: u32,
        panic_on_drop: bool,
        drops: &'a std::sync::atomic::AtomicUsize,
    }

    impl Drop for Counted<'_> {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
            assert!(!self.panic_on_drop, "deliberate occupant destructor panic");
        }
    }

    #[test]
    fn take_drop_and_forgotten_handles_retire_exactly_once() {
        let drops = std::sync::atomic::AtomicUsize::new(0);
        let slots = Slots::new();
        let make = |value| Counted {
            value,
            panic_on_drop: false,
            drops: &drops,
        };
        let mut first = slots.insert(make(1)).expect("insert");
        let (_, generation) = first.identity().expect("live");
        let taken = first.take_if(generation).expect("matching take");
        assert_eq!(first.identity(), None);
        drop(first);
        assert_eq!(drops.load(Ordering::SeqCst), 0, "take transfers the value");
        drop(taken);
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        let forgotten = slots.insert(make(2)).expect("insert");
        let forgotten_index = forgotten.identity().expect("live").0;
        core::mem::forget(forgotten);
        let third = slots.insert(make(3)).expect("insert");
        assert_ne!(third.identity().expect("live").0, forgotten_index);
        assert_eq!(slots.count_live(), 2, "forgotten occupant stays live");
        drop(third);
        assert_eq!(slots.count_live(), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        drop(slots);
        assert_eq!(
            drops.load(Ordering::SeqCst),
            3,
            "table teardown owns the forgotten value"
        );
    }

    #[test]
    fn a_panicking_destructor_does_not_publish_a_free_slot_twice() {
        let drops = std::sync::atomic::AtomicUsize::new(0);
        let slots = Slots::new();
        let first = slots
            .insert(Counted {
                value: 1,
                panic_on_drop: true,
                drops: &drops,
            })
            .expect("insert");
        let retired_index = first.identity().expect("live").0;
        assert!(std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| drop(first))).is_err());
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(slots.count_live(), 0);
        let make = |value| Counted {
            value,
            panic_on_drop: false,
            drops: &drops,
        };
        let second = slots.insert(make(2)).expect("insert");
        let third = slots.insert(make(3)).expect("insert");
        assert_eq!(second.identity().expect("live").0, retired_index);
        assert_ne!(
            second.identity().unwrap().0,
            third.identity().unwrap().0,
            "no duplicate free-list publication or self-loop"
        );
        assert_eq!(second.take().expect("second").value, 2);
        assert_eq!(third.take().expect("third").value, 3);
        assert_eq!(drops.load(Ordering::SeqCst), 3);
        assert_eq!(slots.count_live(), 0);
    }

    #[test]
    fn tokens_pack_and_unpack() {
        let t = pack(true, 7, 3);
        assert_eq!(unpack(t), (true, 7, 3));
        assert_eq!(unpack(pack(false, 0, 1)), (false, 0, 1));
        assert_ne!(pack(false, 0, 1), 0, "a token is never 0");
        assert_eq!(page_of(0), (0, 0));
        assert_eq!(page_of(31), (0, 31));
        assert_eq!(page_of(32), (1, 0));
        assert_eq!(page_of(95), (1, 63));
        assert_eq!(page_of(96), (2, 0));
    }

    #[test]
    fn a_stale_token_never_reaches_the_new_occupant() {
        let mut slots: Slots<String> = Slots::new();
        let Some(first) = slots.insert("first".to_string()) else {
            panic!("insert");
        };
        let (index, generation) = first.identity().expect("live");
        assert_eq!(first.take().as_deref(), Some("first"));
        let Some(mut second) = slots.insert("second".to_string()) else {
            panic!("insert");
        };
        let (again, newer) = second.identity().expect("live");
        assert_eq!(again, index, "the free list hands the slot back");
        assert_ne!(newer, generation, "with the next generation");
        assert_eq!(second.take_if(generation), None, "stale: a no-op");
        assert_eq!(slots.count_live(), 1);
        assert_eq!(second.take().as_deref(), Some("second"));
        assert_eq!(slots.remove(again, newer), None, "removed once");
        assert_eq!(slots.remove(4_000, 1), None, "an unknown index");
        assert_eq!(slots.count_live(), 0);
    }

    #[test]
    fn slots_fill_past_the_first_page() {
        let slots: Slots<u64> = Slots::new();
        let mut held = Vec::new();
        for v in 0..100u64 {
            let Some(at) = slots.insert(v) else {
                panic!("insert");
            };
            held.push(at);
        }
        assert_eq!(slots.count_live(), 100);
        for (v, owned) in held.into_iter().enumerate() {
            assert_eq!(owned.take(), Some(v as u64));
        }
    }

    fn chain_box(serial: u64) -> ChainBox<(), ()> {
        let Some(id) = ChainId::mint(serial) else {
            panic!("mint");
        };
        ChainBox::new(Box::pin(async {}), id, ())
    }

    #[test]
    fn a_wrapped_generation_keeps_chain_ids_distinct() {
        static STASHED: [u8; 5] = *b"stash";
        const SERIAL: u64 = 9;
        assert_eq!(GEN_MAX - 1, (1 << 31) - 2, "2^31-2");
        let table: Slots<ChainBox<(), ()>> = Slots::new();

        let first = chain_box(SERIAL);
        let first_id = *first.id();
        let Some(first) = table.insert(first) else {
            panic!("insert");
        };
        let (index, generation) = first.identity().expect("live");
        assert_eq!(generation, 1, "a fresh slot's first generation");
        let Some(first) = first.take() else {
            panic!("remove");
        };
        assert_eq!(*first.id(), first_id);
        drop(first);
        assert!(
            table.force_generation(index, GEN_MAX - 1),
            "the hook takes the free slot"
        );

        let mut ids = vec![first_id];
        let mut tokens = vec![pack(false, index, generation)];
        for want in [GEN_MAX - 1, GEN_MAX, 1] {
            let next = chain_box(SERIAL);
            let id = *next.id();
            let Some(mut next) = table.insert(next) else {
                panic!("insert");
            };
            let (at, generation) = next.identity().expect("live");
            assert_eq!(at, index, "the free list hands the same slot back");
            assert_eq!(generation, want, "2^31-2, 2^31-1, then the wrap to 1");
            let token = pack(false, at, generation);
            assert_eq!(unpack(token), (false, at, generation), "31 bits round-trip");
            assert_eq!(
                token & TOKEN_SESSION,
                0,
                "the generation never reaches bit 63"
            );
            for old in &tokens {
                let (_, _, stale) = unpack(*old);
                if stale != generation {
                    assert!(
                        next.take_if(stale).is_none(),
                        "an older generation never reaches the occupant"
                    );
                }
            }
            let Some(taken) = next.take() else {
                panic!("remove");
            };
            assert_eq!(*taken.id(), id);
            assert!(
                ids.iter().all(|seen| *seen != id),
                "a ChainId is never reused"
            );
            ids.push(id);
            tokens.push(token);
        }
        assert_eq!(
            tokens[3], tokens[0],
            "after the wrap the slot's token comes round again"
        );
        assert_ne!(ids[3], ids[0], "and the ChainId still differs");

        let stash = ChainBytes::of(Bytes::new(&STASHED), &ids[0]);
        {
            let _current = CurrentGuard::enter(ids[3], 0);
            let read = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| stash.to_vec()));
            assert!(
                read.is_err(),
                "the first chain's bytes are refused under the chain that holds its token now"
            );
        }
        let _current = CurrentGuard::enter(ids[0], 0);
        assert_eq!(stash.to_vec(), b"stash", "and read under their own chain");
    }

    fn fill_and_check<T: Send>(table: &Slots<T>, make: impl Fn(u32) -> T) -> usize {
        const LINE: usize = 128;
        let mut held = Vec::new();
        for v in 0..480u32 {
            let Some(at) = table.insert(make(v)) else {
                panic!("insert");
            };
            held.push(at);
        }
        let mut pages = 0;
        for page in &table.pages {
            let Some(slots) = page.get() else {
                continue;
            };
            pages += 1;
            for slot in slots.iter() {
                assert_eq!(
                    core::ptr::from_ref(slot).addr() % LINE,
                    0,
                    "every slot address is 128-byte aligned"
                );
            }
        }
        let pages_first = core::ptr::from_ref(&table.pages).addr();
        let pages_last = pages_first + size_of_val(&table.pages) - 1;
        let free_first = core::ptr::from_ref(&table.free).addr();
        let free_last = free_first + size_of::<FreeHead>() - 1;
        assert!(
            free_last / LINE < pages_first / LINE || free_first / LINE > pages_last / LINE,
            "free_head shares no 128-byte line with pages"
        );
        for owned in held {
            assert!(owned.take().is_some());
        }
        pages
    }

    #[test]
    fn slots_are_128_byte_aligned() {
        type State = [u8; 48];
        static GLOBAL: Slots<u64> = Slots::new();
        let local: Slots<State> = Slots::new();
        assert_eq!(fill_and_check(&local, |_| [0u8; 48]), 4);
        assert_eq!(fill_and_check(&GLOBAL, u64::from), 4);
        let inst = Inst::<(), State, (), ()>::new(());
        assert_eq!(fill_and_check(inst.sessions(), |_| [0u8; 48]), 4);
        assert_eq!(
            fill_and_check(inst.chains(), |_| chain_box(inst.serial())),
            4
        );
    }

    #[test]
    fn an_insert_and_a_remove_make_one_rmw_each_and_a_miss_none() {
        let table: Slots<u64> = Slots::new();
        let rmw = counting::rmw();
        let Some(first) = table.insert(1) else {
            panic!("insert");
        };
        let (index, generation) = first.identity().expect("live");
        assert_eq!(counting::rmw() - rmw, 1, "a fresh index: one fetch_add");
        let rmw = counting::rmw();
        assert_eq!(first.take(), Some(1));
        assert_eq!(counting::rmw() - rmw, 1, "a remove: one push CAS");
        let rmw = counting::rmw();
        let Some(mut second) = table.insert(2) else {
            panic!("insert");
        };
        let (again, _) = second.identity().expect("live");
        assert_eq!(again, index);
        assert_eq!(counting::rmw() - rmw, 1, "from the free list: one pop CAS");
        let rmw = counting::rmw();
        assert_eq!(second.take_if(generation), None, "stale");
        // The only insertions used index zero: this unknown index cannot hold a live value.
        assert_eq!(table.remove_raw(4_000, 1), None, "unknown");
        assert_eq!(table.count_live(), 1);
        assert_eq!(counting::rmw(), rmw, "a miss and a scan: none");
        assert_eq!(second.take(), Some(2));
        assert_eq!(counting::rmw() - rmw, 1);
    }

    struct Plugin {
        alive: AtomicBool,
    }
    impl Drop for Plugin {
        fn drop(&mut self) {
            self.alive.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    struct Parked<'p> {
        plugin: &'p Plugin,
        saw_alive: &'static AtomicBool,
    }
    impl Drop for Parked<'_> {
        fn drop(&mut self) {
            let alive = self.plugin.alive.load(std::sync::atomic::Ordering::SeqCst);
            self.saw_alive
                .store(alive, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn a_parked_chain_drops_before_its_plugin() {
        type I = Inst<Plugin, (), (), ()>;
        static SAW_ALIVE: AtomicBool = AtomicBool::new(false);
        // Keep raw pointer provenance intact (instead of integer round-trip) so Miri strict-provenance checks the drop borrows.
        let leaked: &'static mut I = Box::leak(Box::new(I::new(Plugin {
            alive: AtomicBool::new(true),
        })));
        let raw = (&raw mut *leaked).cast::<c_void>().cast_const();
        let inst: &I = leaked;
        let parked = Parked {
            plugin: inst.plugin(),
            saw_alive: &SAW_ALIVE,
        };
        let fut: Pin<Box<dyn Future<Output = ()> + Send + '_>> = Box::pin(async move {
            let _keep = &parked;
            core::future::pending::<()>().await;
        });
        let Some(id) = ChainId::mint(inst.serial()) else {
            panic!("mint");
        };
        let mut cb = ChainBox::new(tie(fut), id, ());
        assert!(ChainRef::new(&mut cb).poll().is_pending());
        assert!(inst.chains().insert_raw(cb).is_some());
        // SAFETY: `raw` came from `Box::into_raw` of an `I` and is not used again.
        unsafe { drop_inst::<Plugin, (), (), ()>(raw) };
        assert!(SAW_ALIVE.load(std::sync::atomic::Ordering::SeqCst));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::Slots;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn a_stale_remove_never_reaches_a_new_occupant() {
        loom::model(|| {
            let mut slots = Arc::new(Slots::<u32>::new());
            let (index, generation) = slots.insert_raw(1).expect("insert");
            assert_eq!(slots.remove_raw(index, generation), Some(1));
            let fresh = {
                let slots = Arc::clone(&slots);
                thread::spawn(move || slots.insert_raw(2).expect("insert"))
            };
            let stale = {
                let slots = Arc::clone(&slots);
                thread::spawn(move || slots.remove_raw(index, generation))
            };
            assert_eq!(
                stale.join().expect("stale"),
                None,
                "a stale remove is a no-op"
            );
            let (again, newer) = fresh.join().expect("fresh");
            assert_ne!((again, newer), (index, generation));
            let exclusive = Arc::get_mut(&mut slots).expect("both worker clones were joined");
            assert_eq!(exclusive.get_mut(again, newer).copied(), Some(2));
            assert!(exclusive.get_mut(index, generation).is_none());
        });
    }

    #[test]
    fn concurrent_inserts_take_distinct_slots() {
        loom::model(|| {
            let slots = Arc::new(Slots::<u32>::new());
            let first = {
                let slots = Arc::clone(&slots);
                thread::spawn(move || slots.insert_raw(1).expect("insert"))
            };
            let second = slots.insert_raw(2).expect("insert");
            let first = first.join().expect("first");
            assert_ne!(first.0, second.0, "two live values never share a slot");
            assert_eq!(slots.count_live(), 2);
        });
    }
}
