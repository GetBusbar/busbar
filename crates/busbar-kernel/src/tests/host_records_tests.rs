// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// One write laid on the overlay as a caller lays it: its instance label and its bytes shared.
fn queue(
    p: &PendingRecords,
    instance: &str,
    kind: &'static str,
    key: &[u8],
    value: Vec<u8>,
) -> u64 {
    p.enqueue(
        &Arc::from(instance),
        kind,
        &Arc::from(key),
        &Arc::new(RecordBytes::new(value).unwrap()),
    )
}

#[test]
fn a_queued_write_reads_back_until_its_batch_is_acknowledged() {
    let p = PendingRecords::default();
    assert_eq!(p.get("i", "k", b"a"), None);
    let seq = queue(&p, "i", "k", b"a", b"1".to_vec());
    assert_eq!(p.get("i", "k", b"a"), Some(b"1".to_vec()));
    assert_eq!(p.get("other", "k", b"a"), None);
    assert_eq!(p.get("i", "other", b"a"), None);
    p.acked("i", "k", b"a", seq);
    assert_eq!(p.get("i", "k", b"a"), None);
    assert_eq!(p.queued(), 0);
}

#[test]
fn a_second_write_outlives_the_acknowledgement_of_the_first() {
    let p = PendingRecords::default();
    let first = queue(&p, "i", "k", b"a", b"1".to_vec());
    queue(&p, "i", "k", b"a", b"2".to_vec());
    p.acked("i", "k", b"a", first);
    assert_eq!(p.get("i", "k", b"a"), Some(b"2".to_vec()));
}

#[test]
fn the_overlay_lists_its_kind_under_the_prefix_in_key_order() {
    let p = PendingRecords::default();
    queue(&p, "i", "k", b"b2", b"2".to_vec());
    queue(&p, "i", "k", b"b1", b"1".to_vec());
    queue(&p, "i", "k", b"c", b"x".to_vec());
    queue(&p, "i", "j", b"b3", b"x".to_vec());
    assert_eq!(
        p.under("i", "k", b"b"),
        vec![
            (b"b1".to_vec(), b"1".to_vec()),
            (b"b2".to_vec(), b"2".to_vec())
        ]
    );
}
