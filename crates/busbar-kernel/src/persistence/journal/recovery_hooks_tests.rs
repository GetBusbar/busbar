// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! XRAY2 DEC (XRAY-ROUND2 section 9, R11 item E): an own-journal read decodes its original ONCE.
//! Each original was decoded by `original_at` and again by `RuntimeJournal::record` (a second
//! copy of the whole body), and every read paid two allocations for a head predicate it only
//! used as an ownership check. Counted on the kernel test binary's jemalloc per-thread counter,
//! the least of several samples, against the bare row read of the same original.

use super::*;
use crate::persistence::journal::runtime::{BufferBudget, RuntimeJournal};

/// A body large enough that one extra copy of it is unmistakable next to any fixed overhead.
const BODY: usize = 64 * 1024;
const SAMPLES: usize = 5;

/// The least bytes this thread allocated over `SAMPLES` runs of one awaited read (each must succeed).
macro_rules! least_bytes {
    ($read:expr) => {{
        let mut least = u64::MAX;
        for _ in 0..SAMPLES {
            crate::ThreadAllocated::reset();
            let read = $read.await;
            let bytes = crate::ThreadAllocated::bytes();
            assert!(read.is_ok(), "the read succeeds");
            drop(read);
            least = least.min(bytes);
        }
        least
    }};
}

async fn one_original() -> (
    Arc<CoreStore>,
    Arc<RuntimeJournal>,
    crate::persistence::journal::runtime::Carried,
) {
    let store = crate::real_store::core().await;
    let owner = RuntimeJournal::open(
        store.clone(),
        7,
        BufferBudget {
            records: 64,
            bytes: 4 * 1024 * 1024,
        },
    )
    .await
    .unwrap();
    let run = owner
        .stage_run(&[Entry::new(RecordClass::Transaction, vec![7; BODY])])
        .unwrap();
    owner.confirm(&run).await.unwrap();
    let carried = run.carried().next().unwrap();
    (store, owner, carried)
}

/// WHO: every own-journal read by carried evidence (`RuntimeJournal::record`: the recovery
/// candidate read, the unit checkpoint store's reads).
/// DOES: allocates what the bare row read of that original allocates (the row and ONE decoding),
/// not a second copy of its body.
/// WHY: the original was decoded by `original_at`, its decoding discarded, and decoded again to
/// compare the carried chain hash: 56 reads per request, 290-520 allocations (XRAY-ROUND2 s9).
#[tokio::test]
async fn an_own_original_read_by_its_carried_hash_is_decoded_once() {
    let (store, owner, carried) = one_original().await;
    let verified = owner.verified().unwrap();
    let ordinal = owner.locate(&verified, carried.seq).unwrap();
    let journal = StoreJournal::new(&store, 7).unwrap();
    let row = least_bytes!(journal.original_at(ordinal, None));
    let record = least_bytes!(owner.record(carried));
    assert_eq!(owner.record(carried).await.unwrap().node_seq, carried.seq);
    assert!(
        record < row + (BODY as u64) / 2,
        "a carried read allocates the row and one decoding ({row} bytes), not a second body copy \
         ({record} bytes)"
    );
}

/// WHO: `read_verified_record_at`, `confirm_original_record`, `locate_verified_record`,
/// `names_head` and the selection changes: each first checks the proof names this journal.
/// DOES: the check allocates nothing; a located read allocates exactly what its row read does.
/// WHY: the check was `selected_head_predicate`, which builds (and drops) an address and a copy
/// of the selected head on every read.
#[tokio::test]
async fn a_located_read_allocates_only_its_row() {
    let (store, owner, carried) = one_original().await;
    let verified = owner.verified().unwrap();
    let ordinal = owner.locate(&verified, carried.seq).unwrap();
    let journal = StoreJournal::new(&store, 7).unwrap();
    let row = least_bytes!(journal.original_at(ordinal, None));
    let located = least_bytes!(journal.read_verified_record_at(&verified, carried.seq, ordinal));
    assert!(
        located < row + 48,
        "the ownership check allocates nothing: row {row} bytes, located read {located} bytes"
    );
    let original = journal
        .read_verified_record_at(&verified, carried.seq, ordinal)
        .await
        .unwrap();
    let confirm = least_bytes!(journal.confirm_original_record(&verified, ordinal, &original));
    assert!(
        confirm < row + 48,
        "the ownership check allocates nothing: row {row} bytes, confirm {confirm} bytes"
    );
}

/// WHO: `read_original_at`, the one-decoding read `RuntimeJournal::record` makes.
/// DOES: with the carried chain hash it returns exactly the original `read_verified_record_at`
/// returns; any other hash is `Corrupt`, never another original; no hash is the plain read.
/// WHY: the second decoding it replaces existed only to compare that hash.
#[tokio::test]
async fn a_carried_read_refuses_any_other_chain_hash() {
    let (store, owner, carried) = one_original().await;
    let verified = owner.verified().unwrap();
    let ordinal = owner.locate(&verified, carried.seq).unwrap();
    let journal = StoreJournal::new(&store, 7).unwrap();
    let plain = journal
        .read_verified_record_at(&verified, carried.seq, ordinal)
        .await
        .unwrap();
    let read = journal
        .read_original_at(&verified, carried.seq, ordinal, Some(&carried.hash))
        .await
        .unwrap();
    assert_eq!(read, plain);
    let mut other = carried.hash;
    other[0] ^= 1;
    assert!(matches!(
        journal
            .read_original_at(&verified, carried.seq, ordinal, Some(&other))
            .await,
        Err(Error::Corrupt)
    ));
    assert_eq!(
        journal
            .read_original_at(&verified, carried.seq, ordinal, None)
            .await
            .unwrap(),
        plain
    );
    let allocated = least_bytes!(journal.read_original_at(
        &verified,
        carried.seq,
        ordinal,
        Some(&carried.hash)
    ));
    let row = least_bytes!(journal.original_at(ordinal, None));
    assert!(
        allocated < row + 48,
        "a carried read allocates only its row: row {row} bytes, carried read {allocated} bytes"
    );
}

/// WHO: `names_head`, asked by the runtime whether an observed `H` is the head a proof names.
/// DOES: answers exactly what comparing against `selected_head_predicate`'s expected value
/// answers, for the selected head, a different value and an absent row.
/// WHY: it now compares in place instead of building that predicate.
#[tokio::test]
async fn names_head_agrees_with_the_selected_head_predicate() {
    let (store, owner, _) = one_original().await;
    let verified = owner.verified().unwrap();
    let journal = StoreJournal::new(&store, 7).unwrap();
    let expected = journal.selected_head_predicate(&verified).unwrap().expected;
    let observations = [
        verified.selected.clone(),
        Some(Secret::new(vec![0; 56])),
        None,
    ];
    for observed in &observations {
        assert_eq!(
            journal.names_head(&verified, observed).unwrap(),
            matches_value(&expected, observed)
        );
    }
    assert!(journal
        .names_head(&verified, &verified.selected.clone())
        .unwrap());
}
