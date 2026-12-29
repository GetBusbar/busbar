// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The blocks emptied pipes give back: wiped, bounded, and taken by the next pipe that has bytes.

use super::*;

/// The capacities of this thread's spare blocks, smallest first.
fn spares() -> Vec<usize> {
    let mut held: Vec<usize> = SPARE.with_borrow(|s| s.iter().map(Vec::capacity).collect());
    held.sort_unstable();
    held
}

fn filled(bytes: &[u8]) -> SecureVec {
    let mut pipe = SecureVec::new();
    fit(&mut pipe, bytes.len());
    pipe.extend_from_slice(bytes);
    pipe
}

#[test]
fn an_emptied_pipes_block_serves_the_next_message_at_its_exact_size() {
    let mut pipe = filled(&[b'x'; 900]);
    let block = pipe.as_slice().as_ptr();
    pipe.consume(900);
    release(&mut pipe);
    assert_eq!(
        pipe.capacity(),
        0,
        "the pipe holds nothing between messages"
    );
    assert_eq!(spares().len(), 1);

    let next = filled(b"a smaller message");
    assert_eq!(next.as_slice().as_ptr(), block, "the same memory");
    assert_eq!(next.capacity(), 17, "but the size of its message");
    assert_eq!(next.as_slice(), b"a smaller message");
    assert!(spares().is_empty(), "a block in use is no spare");
}

#[test]
fn a_second_message_is_written_in_the_room_the_taken_block_has() {
    let mut pipe = filled(&[b'x'; 4096]);
    pipe.consume(4096);
    release(&mut pipe);
    let mut next = filled(&[b'a'; 1024]);
    let block = next.as_slice().as_ptr();
    next.extend_from_slice(&[b'b'; 1500]);
    assert_eq!(next.as_slice().as_ptr(), block, "the same memory");
    assert_eq!(next.as_slice()[..1024], [b'a'; 1024]);
    assert_eq!(next.as_slice()[1024..], [b'b'; 1500]);
}

#[test]
fn a_kept_block_holds_no_byte_of_what_it_carried() {
    let mut pipe = filled(&[b'x'; 512]);
    let block = pipe.as_slice().as_ptr();
    pipe.consume(512);
    // Looked at before it is given back: taking a spare zeroes it whatever it held.
    assert!(
        pipe.allocation().iter().all(|b| *b == 0),
        "wiped as it was read"
    );
    release(&mut pipe);
    let kept = spare(512).expect("the block was kept");
    assert_eq!(kept.as_ptr(), block, "the same memory");
    assert!(kept.is_empty(), "nothing in it is live");
}

#[test]
fn a_pipe_that_still_holds_bytes_keeps_its_block() {
    let mut pipe = filled(b"half read");
    pipe.consume(4);
    release(&mut pipe);
    assert_eq!(pipe.as_slice(), b" read");
    assert!(spares().is_empty());
}

#[test]
fn a_thread_keeps_a_few_blocks_of_a_bounded_size_and_the_larger_ones() {
    let give = |size: usize| {
        let mut pipe = SecureVec::with_capacity(size).expect("a block");
        release(&mut pipe);
    };
    give(SPARE_BLOCK + 1);
    assert!(spares().is_empty(), "a block over the bound goes at once");
    for size in [100, 200, 300, 400] {
        give(size);
    }
    give(SPARE_BLOCK);
    assert_eq!(spares(), [200, 300, 400, SPARE_BLOCK], "the least goes");
    give(50);
    assert_eq!(spares(), [200, 300, 400, SPARE_BLOCK]);
    assert!(spares().iter().sum::<usize>() <= SPARES * SPARE_BLOCK);
    // The smallest block with the room is taken.
    assert_eq!(spare(201).map(|b| b.capacity()), Some(300));
    assert_eq!(spare(SPARE_BLOCK + 1), None);
}

#[test]
fn a_conn_between_messages_holds_no_block_in_either_direction() {
    let mut m = MemIo::new();
    let mut io = m.io();
    m.spawn(async move {
        let mut store = [0u8; 64];
        let mut buf = hyper::rt::ReadBuf::new(&mut store);
        let read = |cx: &mut Context<'_>| {
            hyper::rt::Read::poll_read(Pin::new(&mut io), cx, buf.unfilled())
        };
        let _ = std::future::poll_fn(read).await;
    });
    m.feed(b"one message");
    m.run(0, 16);
    let mut io = m.io();
    m.spawn(async move {
        let write = |cx: &mut Context<'_>| {
            hyper::rt::Write::poll_write(Pin::new(&mut io), cx, b"an answer")
        };
        let wrote = std::future::poll_fn(write).await;
        assert_eq!(wrote.ok(), Some(9));
    });
    m.run(0, 16);
    assert_ne!(lock(&m.shared.pipes).write.capacity(), 0);
    let mut out = crate::memio::records::Buf::default();
    let left = m.flush(&mut out, &mut super::tests::AsStated);
    assert!(!left.full);
    assert_eq!(m.held(), 0);
    let pipes = lock(&m.shared.pipes);
    assert_eq!((pipes.read.capacity(), pipes.write.capacity()), (0, 0));
    drop(pipes);
    assert_eq!(spares().len(), 1, "its block waits for the next message");
}
