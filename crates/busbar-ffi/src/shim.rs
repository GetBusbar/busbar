// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin-side FFI entry shims and the `Image` trait implemented by SDK macros.
//!
//! All shims catch unwinds at the `extern "C"` boundary (returning `Status::FAULT`) and enforce
//! `vt`'s entry safety contract: valid image-owned `inst`, exclusive token access for session/chain
//! operations, and chain buffer retention until retirement.

use core::cell::Cell;
use core::ffi::c_void;
use core::future::Future;
use core::panic::AssertUnwindSafe;
use core::pin::Pin;
use std::panic::catch_unwind;

use crate::raw::{Bytes, ChainBytes, ChainId, Host, Out, RawOut, Status, Token};
use crate::slots::{ChainBox, ChainRef, Inst, Slots, drop_inst, pack, tie, unpack};
use crate::vt::{Args, Call, ChainArgs, Entry, Slot};

/// Boxed async chain future allowed to borrow the plugin for `'i`.
pub type ChainFut<'i, R> = Pin<Box<dyn Future<Output = R> + Send + 'i>>;

pub type InstOf<M> =
    Inst<<M as Image>::Plugin, <M as Image>::Session, <M as Image>::Reply, <M as Image>::Inbox>;

/// Outcome of a single chain poll.
pub enum Step {
    Ready(Status),
    Need,
    Fault,
}

/// Outcome of `Image::open`.
pub enum Opening<R, X> {
    Done(Status),
    Chain(ChainFut<'static, R>, X),
}

/// Safe plugin image interface wired into ABI shims by SDK `kind!` and `plugin!` macros.
pub trait Image: Sized + 'static {
    type Plugin: Send + Sync + 'static;
    type Session: Send + 'static;
    type Reply: 'static;
    type Inbox: Send + 'static;
    /// True only for `KindCode::Plane` images; lets entry shims detect wire `FINISH_CLOSED`
    /// records directly so raw writers omitting `Out::mark_session_closed` cannot leak slots.
    const SUPPORTS_FINISH_CLOSED: bool = false;
    /// Global slot table for sessionless `open` chains (`inst == null`).
    fn global() -> &'static Slots<ChainBox<Self::Reply, Self::Inbox>>;
    fn describe(h: &'static Host, out: &mut Out<'_>) -> Status;
    fn open(
        h: &'static Host,
        config: Bytes<'_>,
        chained: ChainBytes,
        flags: u32,
        out: &mut Out<'_>,
    ) -> Opening<Self::Reply, Self::Inbox>;
    fn poll(
        chain: ChainRef<'_, Self::Reply, Self::Inbox>,
        results: Option<ChainBytes>,
        out: &mut Out<'_>,
    ) -> Step;
    fn parked(token: Token, out: &mut Out<'_>) -> Status;
    fn opened(token: Token, out: &mut Out<'_>) -> Status;

    fn health(_p: &Self::Plugin, _h: &'static Host, _out: &mut Out<'_>) -> Status {
        Status::FAULT
    }

    fn drain(_p: &Self::Plugin, _h: &'static Host, _args: Args<'_>, _out: &mut Out<'_>) -> Status {
        Status::OK
    }

    fn call<const S: usize>(
        _p: &Self::Plugin,
        _h: &'static Host,
        _args: Args<'_>,
        _out: &mut Out<'_>,
    ) -> Status {
        Status::FAULT
    }

    fn begin<const S: usize>(
        _p: &Self::Plugin,
        _h: &'static Host,
        _args: Args<'_>,
        _out: &mut Out<'_>,
    ) -> Result<Self::Session, Status> {
        Err(Status::FAULT)
    }

    fn on<const S: usize>(
        _p: &Self::Plugin,
        _h: &'static Host,
        _s: &mut Self::Session,
        _args: Args<'_>,
        _out: &mut Out<'_>,
    ) -> Status {
        Status::FAULT
    }

    fn end<const S: usize>(
        _p: &Self::Plugin,
        _h: &'static Host,
        _s: Self::Session,
        _args: Args<'_>,
        _out: &mut Out<'_>,
    ) -> Status {
        Status::FAULT
    }

    fn start<'i, const S: usize>(
        _p: &'i Self::Plugin,
        _h: &'static Host,
        _args: ChainArgs<'_>,
    ) -> Option<(ChainFut<'i, Self::Reply>, Self::Inbox)> {
        None
    }
}

std::thread_local! {
    static MONO: Cell<u64> = const { Cell::new(0) };
}

/// Returns the host's monotonic nanosecond timestamp for the active entry on this thread, or 0.
pub fn mono_ns() -> u64 {
    MONO.try_with(Cell::get).unwrap_or(0)
}

/// RAII guard restoring the previous thread-local `MONO` reading on return or unwind.
struct Clock(u64);

impl Clock {
    fn enter(mono_ns: u64) -> Clock {
        Clock(MONO.try_with(|m| m.replace(mono_ns)).unwrap_or(0))
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        let _ = MONO.try_with(|m| m.set(self.0));
    }
}

fn contain(f: impl FnOnce() -> Status) -> Status {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(Status::FAULT)
}

/// Runs `tell`, which answers the host with the token of the slot stored `at` (a session's answer is OK, a chain's
/// is NEED). On any status but `want` the host never learns the token and cannot cancel it, so the slot is dropped here.
fn publish<T: Send>(
    table: &Slots<T>,
    at: Option<(u32, u32)>,
    want: Status,
    tell: impl FnOnce(Token) -> Status,
) -> Status {
    let Some((index, generation)) = at else {
        return Status::FAULT;
    };
    let status = contain(|| tell(pack(want == Status::OK, index, generation)));
    if status != want {
        drop(table.remove_raw(index, generation));
    }
    status
}

/// Reconstructs a shared instance reference from `inst`, or `None` if null.
///
/// # Safety
/// `inst` must be null or a live, aligned `InstOf<M>` returned by `Inst::into_instance` that
/// outlives `'e` with no concurrent mutable access to the whole instance.
unsafe fn enter<'e, M: Image>(inst: *const c_void) -> Option<&'e InstOf<M>> {
    // SAFETY: caller guarantees `inst` is null or a live `InstOf<M>` outliving `'e`.
    unsafe { inst.cast::<InstOf<M>>().as_ref() }
}

/// The status of an entry that leaves no chain parked. NEED would have the host resume a token whose slot is gone, so
/// it is FAULT.
fn chainless(status: Status) -> Status {
    if status == Status::NEED {
        Status::FAULT
    } else {
        status
    }
}

fn drive_new<M: Image>(
    table: &Slots<ChainBox<M::Reply, M::Inbox>>,
    mut cb: ChainBox<M::Reply, M::Inbox>,
    out: &mut Out<'_>,
) -> Status {
    let step = catch_unwind(AssertUnwindSafe(|| {
        M::poll(ChainRef::new(&mut cb), None, &mut *out)
    }));
    match step {
        Ok(Step::Ready(status)) => chainless(status),
        Ok(Step::Need) => publish(table, table.insert_raw(cb), Status::NEED, |token| {
            M::parked(token, out)
        }),
        Ok(Step::Fault) | Err(_) => Status::FAULT,
    }
}

/// # Safety
/// Uphold `vt`'s entry safety contract with a live `M` instance for the call duration.
unsafe extern "C" fn plain_entry<M: Image, const S: usize>(
    inst: *const c_void,
    h: &'static Host,
    call: &Call<'_>,
    out: &mut RawOut,
) -> Status {
    // SAFETY: host passes a live `InstOf<M>` pointer from this image and never overlaps `close`.
    let Some(i) = (unsafe { enter::<M>(inst) }) else {
        return Status::FAULT;
    };
    let mut out = Out::new(out, h);
    let _clock = Clock::enter(call.mono_ns());
    contain(|| plain_call::<M, S>(i.plugin(), h, Args::new(call), &mut out))
}

// Sentinel slot indices past `ENTRIES_MAX` so `health` and `drain` reuse `plain_entry`.
const HEALTH_AT: usize = usize::MAX;
const DRAIN_AT: usize = usize::MAX - 1;

fn plain_call<M: Image, const S: usize>(
    p: &M::Plugin,
    h: &'static Host,
    args: Args<'_>,
    out: &mut Out<'_>,
) -> Status {
    if S == HEALTH_AT {
        M::health(p, h, out)
    } else if S == DRAIN_AT {
        M::drain(p, h, args, out)
    } else {
        M::call::<S>(p, h, args, out)
    }
}

pub(crate) const TAG_PLANE_FINISH_CLOSED: u16 = 0x0209;
/// Generic `ANSWER_SLAB` tag (`0x0063`); compile-time asserted equal in `busbar-plugin-sdk`.
pub const TAG_ANSWER_SLAB: u16 = 0x0063;
/// Fixed `AnswerSlab` header size in bytes (88 bytes).
pub const SLAB_HEADER_LEN: usize = 88;
/// Supported `AnswerSlab.version`.
pub const SLAB_VERSION: u16 = 1;
/// Byte offset of `AnswerSlab.flags` (`u32` little-endian).
pub const SLAB_FLAGS_OFF: usize = 4;
/// `AnswerSlab.flags` bit for `FINISH_CLOSED`.
pub const SLAB_FLAG_FINISH_CLOSED: u32 = 1 << 14;
/// Lowest and highest `AnswerSlab.op` values belonging to plane calls (`PLANE_REQUEST..=PLANE_PROBE`).
pub const SLAB_PLANE_OP_MIN: u16 = 1;
pub const SLAB_PLANE_OP_MAX: u16 = 8;

/// Whether a `FINISH_CLOSED` marker (record `0x0209` or a plane `ANSWER_SLAB` with
/// `SLAB_FLAG_FINISH_CLOSED`) is in `bytes`: the one reading both sides retire a session by.
pub(crate) fn bytes_have_finish_closed(mut bytes: &[u8]) -> bool {
    while bytes.len() >= 8 {
        let tag = u16::from_le_bytes([bytes[0], bytes[1]]);
        let reserved = u16::from_le_bytes([bytes[2], bytes[3]]);
        let Ok(len) = usize::try_from(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]))
        else {
            return false;
        };
        let rest = &bytes[8..];
        if rest.len() < len {
            return false;
        }
        if tag == TAG_PLANE_FINISH_CLOSED && reserved == 0 && len == 0 {
            return true;
        }
        if tag == TAG_ANSWER_SLAB && reserved == 0 && len >= SLAB_HEADER_LEN {
            let version = u16::from_le_bytes([rest[0], rest[1]]);
            let op = u16::from_le_bytes([rest[2], rest[3]]);
            let flags = u32::from_le_bytes([
                rest[SLAB_FLAGS_OFF],
                rest[SLAB_FLAGS_OFF + 1],
                rest[SLAB_FLAGS_OFF + 2],
                rest[SLAB_FLAGS_OFF + 3],
            ]);
            if version == SLAB_VERSION
                && (SLAB_PLANE_OP_MIN..=SLAB_PLANE_OP_MAX).contains(&op)
                && flags & SLAB_FLAG_FINISH_CLOSED != 0
            {
                return true;
            }
        }
        let Some(padded) = len.checked_add(7).map(|n| n & !7) else {
            return false;
        };
        bytes = rest.get(padded..).unwrap_or(&[]);
    }
    false
}

/// # Safety
/// Uphold `vt`'s entry safety contract; caller owns the returned session token and retains `inst`.
unsafe extern "C" fn opens_entry<M: Image, const S: usize>(
    inst: *const c_void,
    h: &'static Host,
    call: &Call<'_>,
    out: &mut RawOut,
) -> Status {
    // SAFETY: host passes a live `InstOf<M>` pointer from this image and never overlaps `close`.
    let Some(i) = (unsafe { enter::<M>(inst) }) else {
        return Status::FAULT;
    };
    let mut closed = false;
    let mut out = Out::with_close(out, h, &mut closed);
    let _clock = Clock::enter(call.mono_ns());
    contain(|| {
        let opened = M::begin::<S>(i.plugin(), h, Args::new(call), &mut out);
        match opened {
            Ok(session) => {
                let retired = M::SUPPORTS_FINISH_CLOSED
                    && (out.is_session_closed()
                        || out
                            .written_bytes()
                            .get(16..)
                            .is_some_and(bytes_have_finish_closed));
                if retired {
                    drop(session);
                    // Drop the 16-byte reserved TOKEN prefix written by `plugin::opener` so the
                    // host sees `Status::OK` with no session token and skips `end`/`cancel`.
                    out.drop_reserved_prefix(16);
                    Status::OK
                } else {
                    let at = i.sessions().insert_raw(session);
                    publish(i.sessions(), at, Status::OK, |token| {
                        M::opened(token, &mut out)
                    })
                }
            }
            Err(status) => status,
        }
    })
}

/// # Safety
/// Uphold `vt`'s entry safety contract with exclusive access to the token in `call.session`.
unsafe extern "C" fn on_session_entry<M: Image, const S: usize>(
    inst: *const c_void,
    h: &'static Host,
    call: &Call<'_>,
    out: &mut RawOut,
) -> Status {
    // SAFETY: host passes a live `InstOf<M>` pointer from this image and never overlaps `close`.
    let Some(i) = (unsafe { enter::<M>(inst) }) else {
        return Status::FAULT;
    };
    let mut out = Out::new(out, h);
    let _clock = Clock::enter(call.mono_ns());
    contain(|| {
        let (session, index, generation) = unpack(call.session());
        if !session {
            return Status::FAULT;
        }
        let status = {
            // Exclusive token ownership is enforced by the host's `&mut Session` handle.
            let Some(s) = i.sessions().get_mut_raw(index, generation) else {
                return Status::FAULT;
            };
            M::on::<S>(i.plugin(), h, s, Args::new(call), &mut out)
        };
        // The written record alone retires here: it is what the host reads to stop using the token.
        if status == Status::OK
            && M::SUPPORTS_FINISH_CLOSED
            && bytes_have_finish_closed(out.written_bytes())
        {
            drop(i.sessions().remove_raw(index, generation));
        }
        status
    })
}

/// # Safety
/// Uphold `vt`'s entry safety contract with exclusive ownership of the consumed session token.
unsafe extern "C" fn ends_entry<M: Image, const S: usize>(
    inst: *const c_void,
    h: &'static Host,
    call: &Call<'_>,
    out: &mut RawOut,
) -> Status {
    // SAFETY: host passes a live `InstOf<M>` pointer from this image and never overlaps `close`.
    let Some(i) = (unsafe { enter::<M>(inst) }) else {
        return Status::FAULT;
    };
    let (session, index, generation) = unpack(call.session());
    if !session {
        return Status::FAULT;
    }
    let mut out = Out::new(out, h);
    let _clock = Clock::enter(call.mono_ns());
    contain(|| match i.sessions().remove_raw(index, generation) {
        Some(s) => M::end::<S>(i.plugin(), h, s, Args::new(call), &mut out),
        None => Status::FAULT,
    })
}

/// # Safety
/// Uphold `vt`'s entry safety contract and keep `inst` and all `call` blobs alive until chain retirement.
unsafe extern "C" fn starts_entry<M: Image, const S: usize>(
    inst: *const c_void,
    h: &'static Host,
    call: &Call<'_>,
    out: &mut RawOut,
) -> Status {
    // SAFETY: host passes a live `InstOf<M>` pointer from this image and never overlaps `close`.
    let Some(i) = (unsafe { enter::<M>(inst) }) else {
        return Status::FAULT;
    };
    let mut out = Out::new(out, h);
    let _clock = Clock::enter(call.mono_ns());
    contain(|| {
        let Some(id) = ChainId::mint(i.serial()) else {
            return Status::FAULT;
        };
        let Some((fut, extra)) = M::start::<S>(i.plugin(), h, ChainArgs::new(call, &id)) else {
            return Status::FAULT;
        };
        drive_new::<M>(i.chains(), ChainBox::new(tie(fut), id, extra), &mut out)
    })
}

pub const fn plain<M: Image, const S: usize>() -> Slot<M> {
    let entry: Entry = plain_entry::<M, S>;
    Slot::new(entry)
}
pub(crate) const fn health<M: Image>() -> Entry {
    let entry: Entry = plain_entry::<M, HEALTH_AT>;
    entry
}
pub(crate) const fn drain<M: Image>() -> Entry {
    let entry: Entry = plain_entry::<M, DRAIN_AT>;
    entry
}
pub const fn opens<M: Image, const S: usize>() -> Slot<M> {
    let entry: Entry = opens_entry::<M, S>;
    Slot::new(entry)
}
pub const fn on_session<M: Image, const S: usize>() -> Slot<M> {
    let entry: Entry = on_session_entry::<M, S>;
    Slot::new(entry)
}
pub const fn ends<M: Image, const S: usize>() -> Slot<M> {
    let entry: Entry = ends_entry::<M, S>;
    Slot::new(entry)
}
pub const fn starts<M: Image, const S: usize>() -> Slot<M> {
    let entry: Entry = starts_entry::<M, S>;
    Slot::new(entry)
}

fn head_u32(head: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(head.get(..4)?.try_into().ok()?))
}

/// # Safety
/// Uphold `vt`'s entry safety contract for `call` and `out`; `inst` is ignored.
pub(crate) unsafe extern "C" fn describe<M: Image>(
    _inst: *const c_void,
    h: &'static Host,
    call: &Call<'_>,
    out: &mut RawOut,
) -> Status {
    let mut out = Out::new(out, h);
    let _clock = Clock::enter(call.mono_ns());
    contain(|| M::describe(h, &mut out))
}

/// # Safety
/// Uphold `vt`'s entry safety contract and keep blob 0 alive until any returned open chain retires.
pub(crate) unsafe extern "C" fn open<M: Image>(
    _inst: *const c_void,
    h: &'static Host,
    call: &Call<'_>,
    out: &mut RawOut,
) -> Status {
    let mut out = Out::new(out, h);
    let _clock = Clock::enter(call.mono_ns());
    contain(|| {
        let (Some(flags), Some(config)) = (head_u32(call.head()), call.blobs().first().copied())
        else {
            return Status::FAULT;
        };
        let Some(id) = ChainId::mint(0) else {
            return Status::FAULT;
        };
        let chained = ChainBytes::of(config, &id);
        match M::open(h, config, chained, flags, &mut out) {
            Opening::Done(status) => chainless(status),
            Opening::Chain(fut, extra) => {
                drive_new::<M>(M::global(), ChainBox::new(fut, id, extra), &mut out)
            }
        }
    })
}

/// # Safety
/// Uphold `vt`'s entry safety contract with exclusive token access and retained chain buffers.
pub(crate) unsafe extern "C" fn resume<M: Image>(
    inst: *const c_void,
    h: &'static Host,
    call: &Call<'_>,
    out: &mut RawOut,
) -> Status {
    // SAFETY: host passes null (open chain) or a live `InstOf<M>` pointer from this image.
    let chains = match unsafe { enter::<M>(inst) } {
        Some(i) => i.chains(),
        None => M::global(),
    };
    let tok = call.session();
    let (session, index, generation) = unpack(tok);
    if session {
        return Status::FAULT;
    }
    let Some(results) = call.blobs().first().copied() else {
        return Status::FAULT;
    };
    let mut out = Out::new(out, h);
    let _clock = Clock::enter(call.mono_ns());
    contain(|| {
        // Exclusive token ownership is enforced by the host's `&mut Chain` handle.
        let Some(cb) = chains.get_mut_raw(index, generation) else {
            return Status::FAULT;
        };
        let step = cb.next_step();
        let results = ChainBytes::of_step(results, cb.id(), step);
        let step = catch_unwind(AssertUnwindSafe(|| {
            M::poll(ChainRef::new(cb), Some(results), &mut out)
        }));
        match step {
            Ok(Step::Need) => publish(chains, Some((index, generation)), Status::NEED, |token| {
                M::parked(token, &mut out)
            }),
            Ok(Step::Ready(status)) => {
                drop(chains.remove_raw(index, generation));
                chainless(status)
            }
            Ok(Step::Fault) | Err(_) => {
                drop(chains.remove_raw(index, generation));
                Status::FAULT
            }
        }
    })
}

/// # Safety
/// Uphold `vt::CancelFn`: serialize per token and keep `inst` and chain buffers alive until return.
pub(crate) unsafe extern "C" fn cancel<M: Image>(inst: *const c_void, tok: Token) -> Status {
    // SAFETY: host passes null (open chain) or a live `InstOf<M>` pointer from this image.
    let i = unsafe { enter::<M>(inst) };
    let (session, index, generation) = unpack(tok);
    contain(|| {
        match (i, session) {
            (None, false) => drop(M::global().remove_raw(index, generation)),
            (None, true) => {}
            (Some(i), false) => drop(i.chains().remove_raw(index, generation)),
            (Some(i), true) => drop(i.sessions().remove_raw(index, generation)),
        }
        Status::OK
    })
}

/// # Safety
/// Uphold `vt::CloseFn`: transfer the live `InstOf<M>` allocation once after all entries end.
pub(crate) unsafe extern "C" fn close<M: Image>(inst: *const c_void) -> Status {
    if inst.is_null() {
        return Status::OK;
    }
    contain(|| {
        // SAFETY: `Instance::drop` calls `close` once after all entries end, with no later access.
        unsafe { drop_inst::<M::Plugin, M::Session, M::Reply, M::Inbox>(inst) };
        Status::OK
    })
}
