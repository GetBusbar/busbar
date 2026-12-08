// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The published bounds of the journal's replay base and read-ahead, each proved at its boundary:
//! `KEEP_MAX`, `KEEP_BYTES`, `WALK_RESTART_LIMIT`, `Ahead::BYTES` and `Ahead::MAX_ROWS`.

use super::super::base::{Kept, WALK_RESTART_LIMIT};
use super::*;
use busbar_kernel_wal::Entry;
use std::collections::VecDeque;

const OPEN: BufferBudget = BufferBudget {
    records: 64,
    bytes: 64 * 1024,
};

fn base_of(keep: Vec<Kept>) -> Base {
    Base {
        head: Head {
            count: 9,
            sequence: 20,
            hash: [5; 32],
        },
        records_seal: [6; 32],
        tail: AuditTail {
            chain_seq: 1,
            node_seq: 3,
            fp: [8; 32],
        },
        keep,
    }
}

#[test]
fn keep_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(KEEP_MAX, 4);
    let kept = |copies: u64| -> Vec<Kept> {
        (1..=copies)
            .map(|seq| Kept::from(record(seq, [0; 32], b"boot".to_vec())))
            .collect()
    };
    let at_limit = base_of(kept(4)).encode().unwrap();
    assert!(
        Base::decode(7, &at_limit).is_ok(),
        "4 kept copies are admitted"
    );
    let over = base_of(kept(5)).encode().unwrap();
    assert!(
        matches!(Base::decode(7, &over), Err(Error::Corrupt)),
        "5 kept copies are refused"
    );
}

#[test]
fn keep_bytes_admits_n_and_refuses_n_plus_one() {
    // The kept copies of a base take at most 8 KiB (each with its 4-byte length prefix).
    let fixed = base_of(Vec::new())
        .encode()
        .unwrap()
        .expose(&crate::seal::lend())
        .len();
    let overhead = record(2, [0; 32], Vec::new()).body.len();
    let encoded_with = |stored: usize| {
        let copy = record(2, [0; 32], vec![9; stored - 4 - overhead]);
        assert_eq!(copy.body.len(), stored - 4);
        base_of(vec![Kept::from(copy)]).encode().unwrap()
    };
    let at_limit = encoded_with(8 * 1024);
    assert_eq!(at_limit.expose(&crate::seal::lend()).len() - fixed, 8192);
    assert!(
        Base::decode(7, &at_limit).is_ok(),
        "8192 kept bytes are admitted"
    );
    let over = encoded_with(8 * 1024 + 1);
    assert_eq!(over.expose(&crate::seal::lend()).len() - fixed, 8193);
    assert!(
        matches!(Base::decode(7, &over), Err(Error::Corrupt)),
        "8193 kept bytes are refused"
    );
}

/// The journal's rows after each of four cuts, beginning with the rows before any.
async fn cut_states(
    backend: &Arc<Backend>,
    owner: &Arc<RuntimeJournal>,
) -> Vec<BTreeMap<Address, Secret<Vec<u8>>>> {
    let mut states = vec![backend.state.lock().unwrap().rows.clone()];
    let mut cut = owner.cutter().expect("an Ephemeral journal has one cut");
    for floor in [1100u64, 2500, 3900, 5300] {
        let progress = cut.truncate_through(floor).await;
        assert!(
            matches!(progress, CutProgress::Cut { .. }),
            "cut to {floor}: {progress:?}"
        );
        states.push(backend.state.lock().unwrap().rows.clone());
    }
    states
}

#[tokio::test]
async fn walk_restart_limit_admits_n_and_refuses_n_plus_one() {
    assert_eq!(WALK_RESTART_LIMIT, 3);
    for (rebases, completes) in [(3usize, true), (4, false)] {
        let backend = Arc::new(Backend::default());
        backend.ephemeral.store(true, Ordering::SeqCst);
        let store = Arc::new(attach(backend.clone(), 4).await);
        let owner = RuntimeJournal::open(store.clone(), 7, OPEN).await.unwrap();
        let mut left = RETAIN_TAIL + 6 * CUT_BATCH;
        while left > 0 {
            let take = left.min(4);
            let mut last = None;
            for _ in 0..take {
                last = Some(
                    owner
                        .stage_run(&[Entry::new(RecordClass::Transaction, vec![7; 8])])
                        .unwrap(),
                );
            }
            owner.confirm(&last.unwrap()).await.unwrap();
            left -= take;
        }
        let mut states = cut_states(&backend, &owner).await;
        // The walk begins on the rows before any cut; each restart finds the base moved again.
        backend.state.lock().unwrap().rows = states.remove(0);
        states.truncate(rebases);
        let later = Mutex::new(VecDeque::from(states));
        let weak = Arc::downgrade(&backend);
        *backend.on_read.lock().unwrap() = Some(Arc::new(move |read: &Read| {
            if !read
                .addresses
                .iter()
                .any(|address| address.key.get(24) == Some(&b'R'))
            {
                return;
            }
            let Some(rows) = later.lock().unwrap().pop_front() else {
                return;
            };
            if let Some(backend) = weak.upgrade() {
                backend.state.lock().unwrap().rows = rows;
            }
        }));
        let journal = StoreJournal::new(&store, 7).unwrap();
        let restarts = journal_walk_restarts();
        let walked = journal
            .walk_from_base(
                |_| 0u64,
                |seen, _, _| {
                    *seen += 1;
                    Ok(())
                },
            )
            .await;
        assert!(
            journal_walk_restarts() >= restarts + 3,
            "{rebases} rebases: the walk restarted 3 times"
        );
        if completes {
            assert!(walked.is_ok(), "3 restarts are admitted");
        } else {
            assert!(
                matches!(walked, Err(Error::Busy)),
                "a 4th rebase after 3 restarts answers Busy"
            );
        }
    }
}

fn read_ahead_window(largest_original: usize) -> usize {
    let mut ahead = Ahead::default();
    ahead.fill(vec![Some(Secret::new(vec![0u8; largest_original]))]);
    ahead.window
}

#[test]
fn bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(Ahead::BYTES, 128 * 1024);
    assert_eq!(Ahead::BYTES, 131_072);
    // A window retains about 128 KiB of the largest original seen: 32 of 4096, 31 of 4097.
    assert_eq!(read_ahead_window(4096), 32);
    assert_eq!(read_ahead_window(4097), 31);
    assert_eq!(read_ahead_window(65_536), 2);
    assert_eq!(read_ahead_window(131_072), 1);
    assert_eq!(read_ahead_window(131_073), 1);
}

#[test]
fn max_rows_admits_n_and_refuses_n_plus_one() {
    assert_eq!(Ahead::MAX_ROWS, 32);
    // Small originals never widen a window past 32 rows.
    assert_eq!(read_ahead_window(1), 32);
    assert_eq!(read_ahead_window(4096), 32);
    let mut ahead = Ahead::default();
    ahead.fill(vec![Some(Secret::new(vec![0u8; 1]))]);
    assert_eq!(ahead.next_window(1_000), 32);
    assert_eq!(ahead.next_window(32), 32);
    assert_eq!(ahead.next_window(31), 31);
}

/// Ahead::MAX_ROWS (32): an original sized so the byte target alone gives exactly 32 rows keeps a
/// 32-row window; one sized so the byte target would give 33 rows is held to 32.
#[test]
fn max_rows_keeps_a_window_of_n_and_holds_a_window_of_n_plus_one_to_n() {
    assert_eq!(Ahead::MAX_ROWS, 32);
    let at = Ahead::BYTES / Ahead::MAX_ROWS;
    assert_eq!(Ahead::BYTES / at, Ahead::MAX_ROWS);
    assert_eq!(read_ahead_window(at), Ahead::MAX_ROWS);
    let over = Ahead::BYTES / (Ahead::MAX_ROWS + 1);
    assert_eq!(
        Ahead::BYTES / over,
        Ahead::MAX_ROWS + 1,
        "the byte target alone would read 33 rows"
    );
    assert_eq!(
        read_ahead_window(over),
        Ahead::MAX_ROWS,
        "the window is held to 32 rows"
    );
}
