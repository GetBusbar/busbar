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

/// Row double that records, at every put, how many writes the flusher has taken into the batch it is working.
struct Batches {
    queue: Arc<WriteBehind>,
    seen: Mutex<Vec<usize>>,
}

impl RecordRows for Batches {
    fn record_put(
        &self,
        _schema: RecordSchemaId,
        _key: &[u8],
        _value: &RecordBytes,
    ) -> Result<(), StoreError> {
        let in_flight = self.queue.lock().in_flight;
        self.seen.lock().unwrap().push(in_flight);
        Ok(())
    }
    fn record_get(
        &self,
        _schema: RecordSchemaId,
        _key: &[u8],
    ) -> Result<Option<RecordBytes>, StoreError> {
        Ok(None)
    }
    fn record_scan(
        &self,
        _schema: RecordSchemaId,
        _prefix: &[u8],
        _limit: u32,
    ) -> Result<Vec<(Vec<u8>, RecordBytes)>, StoreError> {
        Ok(Vec::new())
    }
    fn claim(&self, _: &str, _: &str, _: u64, _: u64) -> Result<bool, StoreError> {
        Ok(true)
    }
}

/// Queue `n` plain writes, flush them, and answer how many writes each put found in flight (the size of the
/// batch it was part of).
fn flushed_batch_sizes(n: usize) -> Vec<usize> {
    let queue = Arc::new(WriteBehind::default());
    let pending = PendingRecords::default();
    for i in 0..n {
        let key: Arc<[u8]> = Arc::from(format!("key-{i}").into_bytes());
        queue
            .push_with(|| Write {
                instance: Arc::from("instance"),
                schema: RecordSchemaId::new("state"),
                key: WriteKey::Bytes(key),
                value: WriteBytes::Own(RecordBytes::new(b"v".to_vec()).unwrap()),
                seq: i as u64 + 1,
                owed: Owed::new(Box::new(|_| {})),
                chain: None,
            })
            .expect("within the queue's bound");
    }
    let rows = Batches {
        queue: Arc::clone(&queue),
        seen: Mutex::new(Vec::new()),
    };
    queue.flush(&pending, &rows, &crate::host_chains::ChainBook::default());
    let seen = rows.seen.lock().unwrap().clone();
    seen
}

/// The write-behind flusher takes at most 256 writes per batch: 256 queued writes flush as one batch of 256, a
/// 257th flushes in a second batch of one.
#[test]
fn batch_cap_admits_n_and_refuses_n_plus_one() {
    assert_eq!(BATCH_CAP, 256);
    assert_eq!(flushed_batch_sizes(256), vec![256; 256]);
    let seen = flushed_batch_sizes(257);
    assert_eq!(seen.len(), 257);
    assert_eq!(seen[..256], [256; 256]);
    assert_eq!(seen[256], 1);
}
