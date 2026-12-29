// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side tests of the calling side: holds, leases, chains, and the entry shims they drive.

use super::*;
use crate::raw::{ChainBytes, HostFns, Out, SERVICE_HOLD, SERVICE_RELEASE};

const NO_FNS: HostFns = HostFns {
    now: None,
    mono: None,
    random: None,
    crypto: None,
    log: None,
    log_level: None,
    grow: Some(grow_entry),
    deployment: None,
    service: None,
};

extern "C" fn grow_entry(_ctx: Ctx<'_>, raw: &mut RawOut, need: usize) -> bool {
    grow(raw, need)
}

static HOST: Host = Host::new(0, NO_FNS);

mod holds {
    use super::*;
    use crate::raw::HeldBytes;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    struct Body(Vec<u8>);
    impl lend::Lendable for Body {
        fn lent(&self) -> &[u8] {
            &self.0
        }
    }

    std::thread_local! {
        static OFFER: RefCell<Option<lend::Owner>> = const { RefCell::new(None) };
    }

    extern "C" fn no_other(_: Ctx<'_>, _: u64, _: &Call<'_>, _: &mut RawOut) -> Status {
        Status::REFUSED
    }

    struct Lends;
    impl lend::Lender for Lends {
        const SERVICE: lend::Service = no_other;
        fn offered() -> Option<lend::Owner> {
            OFFER.with_borrow(Clone::clone)
        }
        fn contain(body: impl FnOnce()) {
            body();
        }
    }

    static LENDS: Host = lend::table::<Lends>(NO_FNS);

    /// The hold ledger is the process's: one test at a time counts on it.
    fn alone() -> MutexGuard<'static, ()> {
        static ALONE: Mutex<()> = Mutex::new(());
        ALONE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn offer(body: &[u8]) -> Arc<Body> {
        let owner = Arc::new(Body(body.to_vec()));
        OFFER.set(Some(Arc::clone(&owner) as lend::Owner));
        owner
    }

    /// What any safe plugin code can do: call the service with ids and arguments of its choice.
    fn service(id: u64, call: &Call<'_>, out: &mut RawOut) -> Status {
        let service = LENDS.fns().service.expect("the table serves holds");
        LENDS.scoped(|ctx| service(ctx, id, call, out))
    }

    fn release(handle: u64, blob: Bytes<'_>) -> Status {
        let head = handle.to_le_bytes();
        let mut answer = [0; RawOut::MIN];
        service(
            SERVICE_RELEASE,
            &Call::new(0, &head, &[], &[blob]),
            &mut RawOut::over(&mut answer),
        )
    }

    #[test]
    fn a_handle_tells_nothing_of_another_holds_handle() {
        let _alone = alone();
        let owner = offer(b"one request, seen by two planes");
        let held = HeldBytes::hold(&LENDS, Bytes::new(&owner.0)).expect("held");
        let mut answer = [0; RawOut::MIN];
        let status = service(
            SERVICE_HOLD,
            &Call::new(0, &[], &[], &[Bytes::new(&owner.0)]),
            &mut RawOut::over(&mut answer),
        );
        assert_eq!(status, Status::OK);
        let own = u64::from_le_bytes(answer[..8].try_into().expect("eight bytes"));
        OFFER.set(None);
        assert_eq!(Arc::strong_count(&owner), 3, "ours and the two holds'");
        for near in 1..=1024 {
            for guess in [own.wrapping_sub(near), own.wrapping_add(near), near] {
                assert_eq!(release(guess, Bytes::new(&owner.0)), Status::FAULT);
            }
        }
        assert_eq!(Arc::strong_count(&owner), 3, "no guess released a hold");
        assert_eq!(held.get(), b"one request, seen by two planes");
        assert_eq!(release(own, Bytes::new(&owner.0)), Status::OK);
        assert_eq!(release(own, Bytes::new(&owner.0)), Status::FAULT, "once");
        drop(held);
        assert_eq!(Arc::strong_count(&owner), 1);
    }

    #[test]
    fn a_blob_is_judged_by_its_range_and_never_read() {
        let _alone = alone();
        let owner = offer(b"lent");
        let end = owner.0.as_ptr().wrapping_add(owner.0.len());
        for blob in [
            Bytes::stated(core::ptr::null(), 8),
            Bytes::stated(core::ptr::without_provenance(16), 8),
            Bytes::stated(owner.0.as_ptr(), usize::MAX),
            Bytes::stated(owner.0.as_ptr(), owner.0.len() + 1),
            Bytes::stated(end, 1),
        ] {
            let mut answer = [0; RawOut::MIN];
            let status = service(
                SERVICE_HOLD,
                &Call::new(0, &[], &[], &[blob]),
                &mut RawOut::over(&mut answer),
            );
            assert_eq!(status, Status::REFUSED);
            assert_eq!(release(1, blob), Status::FAULT);
        }
        OFFER.set(None);
        assert_eq!(Arc::strong_count(&owner), 1);
    }

    #[test]
    fn a_hold_whose_answer_block_takes_no_handle_keeps_nothing() {
        let _alone = alone();
        let owner = offer(b"lent");
        let call_blobs = [Bytes::new(&owner.0)];
        let call = Call::new(0, &[], &[], &call_blobs);
        let mut null = RawOut::stated(core::ptr::null_mut(), 0, 8);
        assert_eq!(service(SERVICE_HOLD, &call, &mut null), Status::FAULT);
        let mut short = [0; 4];
        let status = service(SERVICE_HOLD, &call, &mut RawOut::over(&mut short));
        assert_eq!(status, Status::FAULT);
        OFFER.set(None);
        assert_eq!(Arc::strong_count(&owner), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "takes every hold there is")]
    fn holds_past_the_most_there_may_be_are_refused_until_one_is_released() {
        let _alone = alone();
        let owner = offer(b"lent");
        let hold = || HeldBytes::hold(&LENDS, Bytes::new(&owner.0));
        let mut held: Vec<_> = (0..lend::HOLDS_MAX).map(|_| hold()).collect();
        assert!(held.iter().all(Option::is_some));
        assert_eq!(lend::held_count(), lend::HOLDS_MAX);
        assert!(hold().is_none(), "the plane copies instead");
        held.pop();
        held.push(hold());
        assert!(held.last().is_some_and(Option::is_some));
        OFFER.set(None);
        drop(held);
        assert_eq!(lend::held_count(), 0);
        assert_eq!(Arc::strong_count(&owner), 1);
    }
}

#[test]
fn an_answer_into_a_null_block_writes_nothing() {
    let mut raw = RawOut::stated(core::ptr::null_mut(), 0, 8);
    assert!(!answer(&mut raw, b"handle"));
    assert!(raw.is_empty());
    assert!(answer(&mut raw, b""), "nothing to write fits anywhere");
}

/// Fills the plugin's whole writable window past the first `from` bytes, as an entry that reports fewer may.
fn scribble(lease: &OutLease<'_>, from: usize) {
    let window = lease.raw.cap();
    ACTIVE.with_borrow_mut(|stack| {
        let buf = stack.owned_mut(lease.serial).expect("an owned block");
        buf[from..window].fill(0xEE);
    });
}

#[test]
fn a_block_past_the_pooled_classes_is_wiped_over_its_whole_window() {
    const MIB: usize = 1 << 20;
    let mut lease = OutLease::new(vec![0; 4 << 10], 8 * MIB).expect("a lease");
    {
        let mut out = Out::new(lease.arm(), &HOST);
        assert!(out.room(MIB + 1));
        assert!(out.append(b"abc"));
    }
    let window = lease.raw.cap();
    assert!((MIB + 1..2 * MIB).contains(&window), "{window}");
    let grown = grows_on_this_thread();
    assert!(
        Out::new(lease.arm(), &HOST).room(window),
        "widened in place"
    );
    assert_eq!(grows_on_this_thread(), grown, "with no new block");
    assert!(lease.raw.cap() >= window + 3);
    scribble(&lease, 3);
    let (buf, len) = lease.into_buf();
    assert_eq!((len, &buf[..3]), (3, &b"abc"[..]));
    assert!(buf[3..].iter().all(|&byte| byte == 0), "every byte wiped");
}

#[test]
fn a_grow_past_any_allocation_is_refused() {
    let mut lease = OutLease::new(vec![0; 64], usize::MAX).expect("a lease");
    assert!(!grow(lease.arm(), isize::MAX as usize + 1));
    assert!(!grow(lease.arm(), usize::MAX));
    assert_eq!(lease.raw.cap(), 64);
}

#[test]
fn a_length_past_the_block_is_cut_to_it() {
    let mut lease = OutLease::new(vec![0; 16], 16).expect("a lease");
    lease.raw = RawOut::stated(core::ptr::null_mut(), 1 << 20, 16);
    assert!(lease.with_answer(<[u8]>::is_empty));
    let (buf, len) = lease.into_buf();
    assert_eq!((buf.len(), len), (16, 16));
}

#[test]
fn an_answer_being_read_leaves_room_for_other_entries() {
    let mut lease = OutLease::new(vec![0; 16], 16).expect("a lease");
    assert!(Out::new(lease.arm(), &HOST).append(b"outer"));
    let inner = lease.with_answer(|outer| {
        assert_eq!(outer, b"outer");
        let mut lease = OutLease::new(vec![0; 16], 16).expect("a nested lease");
        assert!(Out::new(lease.arm(), &HOST).append(b"inner"));
        lease.with_answer(<[u8]>::to_vec)
    });
    assert_eq!(inner, b"inner");
    let unwound = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
        lease.with_answer::<()>(|_| panic!("the reader gave up"))
    }));
    assert!(unwound.is_err());
    assert_eq!(lease.with_answer(<[u8]>::to_vec), b"outer", "still there");
}

#[test]
fn a_clean_block_refused_for_depth_comes_back() {
    let held: Vec<_> = (0..DEPTH)
        .map(|_| OutLease::new(Vec::new(), 0).expect("within depth"))
        .collect();
    let Err(block) = OutLease::clean(vec![0; 32], 32) else {
        panic!("past the depth");
    };
    assert_eq!(block.len(), 32);
    drop(held);
    assert!(OutLease::clean(block, 32).is_ok());
}

#[test]
fn finish_closed_is_read_from_a_plane_slab_only() {
    use crate::shim::{
        SLAB_FLAG_FINISH_CLOSED, SLAB_FLAGS_OFF, SLAB_HEADER_LEN, SLAB_PLANE_OP_MAX,
        SLAB_PLANE_OP_MIN, SLAB_VERSION, TAG_ANSWER_SLAB,
    };
    let slab = |version: u16, op: u16, flags: u32, len: usize| {
        let mut body = vec![0u8; len];
        body[..2].copy_from_slice(&version.to_le_bytes());
        body[2..4].copy_from_slice(&op.to_le_bytes());
        body[SLAB_FLAGS_OFF..SLAB_FLAGS_OFF + 4].copy_from_slice(&flags.to_le_bytes());
        // One record before it: the reader walks to the slab.
        let mut bytes = vec![
            0x01, 0x01, 0, 0, 3, 0, 0, 0, b'a', b'b', b'c', 0, 0, 0, 0, 0,
        ];
        bytes.extend_from_slice(&TAG_ANSWER_SLAB.to_le_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&u32::try_from(len).expect("short").to_le_bytes());
        bytes.extend_from_slice(&body);
        bytes
    };
    let closed = SLAB_FLAG_FINISH_CLOSED;
    for op in SLAB_PLANE_OP_MIN..=SLAB_PLANE_OP_MAX {
        assert!(has_finish_closed(&slab(
            SLAB_VERSION,
            op,
            closed,
            SLAB_HEADER_LEN
        )));
    }
    for (version, op, flags, len) in [
        (SLAB_VERSION, SLAB_PLANE_OP_MIN, !closed, SLAB_HEADER_LEN),
        (SLAB_VERSION + 1, SLAB_PLANE_OP_MIN, closed, SLAB_HEADER_LEN),
        (SLAB_VERSION, 0, closed, SLAB_HEADER_LEN),
        (SLAB_VERSION, SLAB_PLANE_OP_MAX + 1, closed, SLAB_HEADER_LEN),
        (SLAB_VERSION, SLAB_PLANE_OP_MIN, closed, SLAB_HEADER_LEN - 8),
    ] {
        assert!(!has_finish_closed(&slab(version, op, flags, len)));
    }
    let mut cut = slab(SLAB_VERSION, SLAB_PLANE_OP_MIN, closed, SLAB_HEADER_LEN);
    cut.pop();
    assert!(!has_finish_closed(&cut), "a record cut short");
}

mod chains {
    use super::*;
    use crate::header::{LinkedPlugin, STAMP_KIND_AT, STAMP_SIZE, StampBytes, plugin};
    use crate::raw::Str;
    use crate::shim::{self, ChainFut, Image, Opening, Step};
    use crate::slots::{ChainBox, ChainRef, Inst, Slots};
    use crate::vt::{ChainArgs, Table, kind};
    use core::task::Poll;
    use std::sync::Mutex;

    /// Every result the chain was ever handed, kept as a careless image would.
    type Stash = Arc<Mutex<Vec<ChainBytes>>>;

    pub struct Hoarder;

    static GLOBAL: Slots<ChainBox<(), Stash>> = Slots::new();

    std::thread_local! {
        static OPENS: Cell<u32> = const { Cell::new(0) };
        /// What the last poll read of the start argument, then of each stashed result.
        static READ: RefCell<Vec<Option<Vec<u8>>>> = const { RefCell::new(Vec::new()) };
    }

    fn put(out: &mut Out<'_>, tag: u16, value: u64) -> bool {
        let mut bytes = [0u8; 16];
        bytes[..2].copy_from_slice(&tag.to_ne_bytes());
        bytes[4..8].copy_from_slice(&8u32.to_ne_bytes());
        bytes[8..].copy_from_slice(&value.to_le_bytes());
        out.append(&bytes)
    }

    fn read(bytes: &ChainBytes) -> Option<Vec<u8>> {
        std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| bytes.to_vec())).ok()
    }

    impl Image for Hoarder {
        type Plugin = ();
        type Session = ();
        type Reply = ();
        type Inbox = Stash;
        fn global() -> &'static Slots<ChainBox<(), Stash>> {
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
        ) -> Opening<(), Stash> {
            OPENS.set(OPENS.get() + 1);
            let address = Box::new(Inst::<(), (), (), Stash>::new(())).into_instance();
            assert!(put(out, TAG_INSTANCE, address));
            Opening::Done(Status::OK)
        }
        fn poll(
            mut chain: ChainRef<'_, (), Stash>,
            results: Option<ChainBytes>,
            _out: &mut Out<'_>,
        ) -> Step {
            if let Some(results) = results {
                chain.extra().lock().expect("one thread").push(results);
            }
            match chain.poll() {
                // Not a status a finished chain may have.
                Poll::Ready(()) => Step::Ready(Status::NEED),
                Poll::Pending => Step::Need,
            }
        }
        fn parked(token: Token, out: &mut Out<'_>) -> Status {
            assert!(put(out, TAG_TOKEN, token));
            Status::NEED
        }
        fn opened(_token: Token, _out: &mut Out<'_>) -> Status {
            Status::FAULT
        }
        fn start<'i, const S: usize>(
            _p: &'i (),
            _h: &'static Host,
            args: ChainArgs<'_>,
        ) -> Option<(ChainFut<'i, ()>, Stash)> {
            let argument = args.blob(0)?;
            let mut polls = *args.head().first()?;
            let stash = Stash::default();
            let kept = Arc::clone(&stash);
            let polled = core::future::poll_fn(move |_| {
                let mut seen = vec![read(&argument)];
                seen.extend(kept.lock().expect("one thread").iter().map(read));
                READ.set(seen);
                polls -= 1;
                if polls == 0 {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            });
            Some((Box::pin(polled), stash))
        }
    }

    static TABLE: Table<Hoarder, 1> = Table::new([shim::starts::<Hoarder, 0>()]);
    static STAMP: StampBytes = {
        let mut bytes = [0u8; STAMP_SIZE];
        bytes[STAMP_KIND_AT] = KindCode::Secret as u8;
        StampBytes(bytes)
    };
    static PLUGIN: LinkedPlugin = plugin::<Hoarder, kind::Secret, 1>(&TABLE, &STAMP, Str::EMPTY);

    fn lease() -> OutLease<'static> {
        OutLease::new(vec![0; 256], 256).expect("a free ACTIVE slot")
    }

    fn opened() -> Instance<kind::Secret> {
        let image = Admitted::linked(&PLUGIN).expect("the fixture header is whole");
        let OpenAnswer::Done(Status::OK, Some(inst)) =
            image.open::<kind::Secret>(&HOST, Vec::new(), 0, &mut lease())
        else {
            panic!("the fixture opens");
        };
        inst
    }

    /// Starts a chain that finishes at poll `polls`.
    fn started(inst: &Instance<kind::Secret>, polls: u8) -> Started<'_, kind::Secret> {
        let mut bufs = ChainBufs::new();
        let at = bufs.push(b"argument".to_vec());
        inst.start(
            0,
            bufs,
            |bufs, cross| cross(&Call::new(0, &[polls], &[], &[bufs.get(at)])),
            &mut lease(),
        )
    }

    #[test]
    fn a_result_reads_in_its_step_and_the_next_and_never_after_the_host_freed_it() {
        let inst = opened();
        let Started::Need(mut chain) = started(&inst, u8::MAX) else {
            panic!("the first poll pends");
        };
        let some = |bytes: &[u8]| Some(bytes.to_vec());
        let mut step = |results: &[u8]| {
            let resumed = chain.resume(results.to_vec(), &mut lease());
            assert!(matches!(resumed, Resumed::Need));
            READ.take()
        };
        assert_eq!(step(b"one"), [some(b"argument"), some(b"one")]);
        assert_eq!(
            step(b"two"),
            [some(b"argument"), some(b"one"), some(b"two")]
        );
        assert_eq!(
            step(b"three"),
            [some(b"argument"), None, some(b"two"), some(b"three")]
        );
        assert_eq!(
            step(b""),
            [some(b"argument"), None, None, some(b"three"), some(b"")]
        );
    }

    #[test]
    fn a_chain_that_ends_with_need_is_a_fault() {
        let inst = opened();
        assert!(matches!(started(&inst, 1), Started::Done(Status::FAULT)));
        let Started::Need(mut chain) = started(&inst, 2) else {
            panic!("the first poll pends");
        };
        assert!(matches!(
            chain.resume(Vec::new(), &mut lease()),
            Resumed::Done(Status::FAULT, None)
        ));
        assert_eq!(chain.token(), 0, "nothing left to resume or cancel");
    }

    std::thread_local! {
        static BACK: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    }

    #[test]
    fn a_lent_result_block_crosses_uncopied_and_comes_back_zeroed() {
        fn back(block: Vec<u8>) {
            BACK.with_borrow_mut(|blocks| blocks.push(block));
        }
        let inst = opened();
        let Started::Need(mut chain) = started(&inst, u8::MAX) else {
            panic!("the first poll pends");
        };
        let mut block = vec![0u8; 64];
        block[..6].copy_from_slice(b"secret");
        let at = block.as_ptr();
        let mut results = ChainBufs::new();
        results.lend_block(block, 6, back);
        assert!(matches!(
            chain.resume_with(results, &mut lease()),
            Resumed::Need
        ));
        assert_eq!(READ.take()[1].as_deref(), Some(&b"secret"[..]));
        assert!(BACK.with_borrow(Vec::is_empty), "kept for the next step");
        assert!(matches!(
            chain.resume(Vec::new(), &mut lease()),
            Resumed::Need
        ));
        let blocks = BACK.take();
        assert_eq!((blocks.len(), blocks[0].as_ptr()), (1, at));
        assert!(blocks[0].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn an_image_of_another_kind_is_never_entered() {
        let image = Admitted::linked(&PLUGIN).expect("the fixture header is whole");
        let before = OPENS.get();
        assert!(matches!(
            image.open::<kind::Store>(&HOST, Vec::new(), 0, &mut lease()),
            OpenAnswer::Done(Status::FAULT, None)
        ));
        assert_eq!(OPENS.get(), before, "an instance it opened would leak");
        drop(opened());
        assert_eq!(OPENS.get(), before + 1);
    }

    #[test]
    fn fenced_ffi_secret_copy_and_shift_cover_all_lengths_and_overlaps() {
        for n in 0..=96usize {
            let src: Vec<u8> = (0..n).map(|i| (i.wrapping_mul(29) ^ 0x3C) as u8).collect();
            let mut dst = vec![0xEEu8; n + 4];
            crate::raw::reset_secret_copied_bytes();
            crate::raw::copy_secret_bytes(&mut dst[..n], &src);
            assert_eq!(&dst[..n], src.as_slice(), "copy_secret_bytes len={n}");
            assert!(dst[n..].iter().all(|&b| b == 0xEE));
            assert_eq!(crate::raw::secret_copied_bytes(), n);

            let mut lease = OutLease::new(vec![0u8; 256], 256).expect("lease");
            crate::raw::reset_secret_copied_bytes();
            assert!(Out::new(lease.arm(), &HOST).append_secret(&src));
            assert_eq!(crate::raw::secret_copied_bytes(), n);
            let (buf, len) = lease.into_buf();
            assert_eq!((len, &buf[..n]), (n, src.as_slice()));
        }
        for prefix in [0usize, 1, 5, 7, 8, 9, 16, 24, 32, 37] {
            for rest in 0..=72usize {
                let payload: Vec<u8> = (0..rest)
                    .map(|i| (i.wrapping_mul(17) ^ 0x6B) as u8)
                    .collect();
                let mut lease = OutLease::new(vec![0u8; 256], 256).expect("lease");
                {
                    let mut out = Out::new(lease.arm(), &HOST);
                    let pad = vec![0xAAu8; prefix];
                    assert!(out.append_secret(&pad));
                    assert!(out.append_secret(&payload));
                    out.drop_reserved_prefix(prefix);
                }
                let (buf, len) = lease.into_buf();
                assert_eq!(len, rest, "prefix={prefix} rest={rest}");
                assert_eq!(
                    &buf[..rest],
                    payload.as_slice(),
                    "prefix={prefix} rest={rest}"
                );
                assert!(buf[rest..].iter().all(|&b| b == 0), "discarded tail wiped");
            }
        }
    }

    #[test]
    fn out_lease_exposes_1kib_then_2kib_then_4kib_within_class0_and_wipes_exposed() {
        let mut lease = OutLease::new(vec![0u8; 4 << 10], 64 << 10).expect("lease");
        assert_eq!(lease.raw.cap(), 1024);
        let grown_before = grows_on_this_thread();
        assert!(grow(lease.arm(), 1200));
        assert_eq!(lease.raw.cap(), 2048);
        assert_eq!(grows_on_this_thread(), grown_before, "same 4 KiB block");
        assert!(grow(lease.arm(), 2500));
        assert_eq!(lease.raw.cap(), 4096);
        assert_eq!(
            grows_on_this_thread(),
            grown_before,
            "still same 4 KiB block"
        );
        assert!(Out::new(lease.arm(), &HOST).append(b"abc"));
        let (buf, len) = lease.into_buf();
        assert_eq!((buf.len(), len, &buf[..3]), (4096, 3, &b"abc"[..]));
        assert!(buf[3..].iter().all(|&b| b == 0), "every exposed byte wiped");
    }
}
