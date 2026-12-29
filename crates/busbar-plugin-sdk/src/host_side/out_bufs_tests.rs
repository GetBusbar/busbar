// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side tests of the custody of Need results and answer blocks.

use super::*;
use crate::host_side::needs::NeedOut;
use crate::need::op;
use crate::secure::{copied_bytes, reset_copied_bytes};

const SECRET: &[u8] = b"a resolved secret";

/// The bytes a growth moves byte by byte out of a results block that holds `written`.
fn moved(write: impl FnOnce(&mut NeedOut<'_>)) -> (usize, usize) {
    let mut results = BufQueues::global().acquire(1 << 20);
    let mut out = NeedOut::begin(&mut results, op::SECRET, 1 << 16).expect("room");
    write(&mut out);
    out.finish(crate::need::need_status::OK);
    let held = results.bytes().len();
    reset_copied_bytes();
    results.room(CLASSES[0]).expect("grows");
    (copied_bytes(), held)
}

#[test]
fn a_result_is_written_and_moved_as_a_secret() {
    reset_copied_bytes();
    let (moved, held) = moved(|out| {
        out.put0(SECRET).expect("fits");
        assert_eq!(copied_bytes(), SECRET.len(), "written byte by byte");
    });
    assert_eq!(moved, held, "and moved so when the block grows");
}

#[test]
fn bytes_read_straight_into_a_result_are_moved_as_a_secret() {
    let (moved, held) = moved(|out| {
        out.spare0(SECRET.len()).copy_from_slice(SECRET);
        out.commit0(SECRET.len());
    });
    assert_eq!(moved, held);
}

#[test]
fn a_block_no_entry_could_take_stays_held() {
    let nested: Vec<_> = (0..crate::ffi::host::DEPTH)
        .map(|_| OutLease::new(Vec::new(), 0).expect("within depth"))
        .collect();
    let mut buf = BufQueues::global().acquire(1 << 20);
    let block = buf.whole().as_ptr();
    assert!(buf.lend(|_| ()).is_none(), "one entry too deep");
    assert!(buf.is_held(), "the block goes back to its queue");
    assert_eq!(buf.whole().as_ptr(), block);
    drop(nested);
    assert!(buf.lend(|_| ()).is_some());
}

#[test]
fn acquire_sized_past_64k_does_not_jump_to_1mib() {
    let want = CLASSES[1] + 1;
    let mut buf = BufQueues::global().acquire_sized(want, CLASSES[2]);
    assert!(buf.capacity() >= want);
    assert!(
        buf.capacity() < CLASSES[2],
        "crossing 64 KiB by 1 byte must not jump straight to 1 MiB (got {} bytes)",
        buf.capacity()
    );
    let payload = vec![0x5Au8; want];
    buf.put_bytes(&payload).expect("fits right-sized block");
    assert_eq!(buf.bytes(), payload.as_slice());
    assert!(buf.whole()[want..].iter().all(|&b| b == 0));
}
