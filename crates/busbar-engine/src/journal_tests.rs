// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Journal frame and row layout tests.

use super::*;

#[test]
fn an_undersized_store_is_refused_at_admission() {
    let (opened, held) = fixture::bounded_store("journal-undersized", false);
    assert!(matches!(opened, Err(ref why) if why.contains("CommitBoundTooSmall")));
    assert_eq!(lock(&held).opens, 0, "admission precedes plugin open");
    assert!(lock(&held).rows.is_empty());
    assert_eq!(lock(&held).generation, 0);
}

#[test]
fn the_minimum_store_bound_still_opens_and_roundtrips() {
    let (store, _held) = fixture::bounded_store("journal-minimum", true);
    let store = store.expect("minimum admitted");
    assert_eq!(store.store().commit_out(), 256 << 10);
    let journal = fixture::run(Journal::open(store, 7)).expect("minimum admitted");
    let entries = [(Class::Access, 1, b"access".as_slice())];
    assert_eq!(fixture::run(journal.append(&entries, &[])), Ok(1));
    let frames = fixture::run(journal.frames()).expect("minimum reads its writes");
    assert_eq!(frames[0].body, b"access");
}

#[test]
fn a_frame_is_rc1s_header_and_body() {
    let frame = Frame::link(Class::Transaction, 7, 1, 2, b"body".to_vec(), [0; 32]);
    let bytes = frame.encode().expect("encodes");
    assert_eq!(bytes.len(), 164);
    assert_eq!(&bytes[..4], b"BJRN");
    assert_eq!(bytes[4..6], 1u16.to_le_bytes());
    assert_eq!(bytes[6], 1, "Transaction is class 1");
    assert_eq!(bytes[8..16], 7u64.to_le_bytes());
    assert_eq!(bytes[16..24], 1u64.to_le_bytes());
    assert_eq!(bytes[40..48], 2u64.to_le_bytes());
    assert_eq!(bytes[56..60], 4u32.to_le_bytes());
    assert_eq!(bytes[64..96], busbar_crypto::sha256(b"body"));
    assert_eq!(bytes[128..160], busbar_crypto::sha256(&bytes[..128]));
    assert_eq!(Frame::decode(&bytes), Some(frame.clone()));
    assert!(frame.verified());
    let mut edited = bytes.clone();
    edited[160] ^= 1;
    assert!(!Frame::decode(&edited).expect("still a frame").verified());
    let mut reserved = bytes;
    reserved[7] = 1;
    assert_eq!(
        Frame::decode(&reserved),
        None,
        "a reserved byte is not zero"
    );
}

#[test]
fn a_body_reads_back_its_little_endian_fields() {
    let mut body = Body::default();
    body.bytes(&[1, 2]).text("k").num(9);
    let bytes = body.finish();
    assert_eq!(bytes[..8], 2u64.to_le_bytes());
    let mut reader = Reader::new(&bytes);
    assert_eq!(reader.bytes(), Some(&[1u8, 2][..]));
    assert_eq!(reader.text(), Some("k"));
    assert_eq!(reader.num(), Some(9));
    assert_eq!(reader.num(), None);
}

#[test]
fn the_head_row_is_rc1s() {
    let head = Head {
        count: 2,
        sequence: 3,
        hash: [9; 32],
    };
    let bytes = head.encode();
    assert_eq!(bytes.len(), 56);
    assert_eq!(&bytes[..8], b"BBJHEAD1");
    assert_eq!(bytes[8..16], 2u64.to_le_bytes());
    assert_eq!(Head::decode(&bytes), Some(head));
}

#[test]
fn the_base_row_is_rc1s_and_keeps_only_this_nodes_originals_below_it() {
    let bootstrap = Frame::link(Class::Bootstrap, 7, 1, 2, b"keys".to_vec(), [0; 32])
        .encode()
        .expect("encodes");
    let base = Base {
        head: Head {
            count: 3,
            sequence: 3,
            hash: [9; 32],
        },
        tail: Tail {
            chain_seq: 2,
            node_seq: 3,
            fp: [8; 32],
        },
        kept: vec![bootstrap.clone()],
    };
    let bytes = base.encode();
    assert_eq!(&bytes[..8], b"BBJBASE1");
    assert_eq!(bytes[8..16], 3u64.to_le_bytes());
    assert_eq!(bytes[24..56], [9; 32]);
    assert_eq!(bytes[56..88], [0; 32], "no original-byte seal yet");
    assert_eq!(bytes[88..96], 2u64.to_le_bytes());
    assert_eq!(bytes[104..136], [8; 32]);
    assert_eq!(bytes[136..140], 1u32.to_le_bytes());
    assert_eq!(bytes[140..144], 164u32.to_le_bytes());
    assert_eq!(bytes.len(), 144 + bootstrap.len());
    assert_eq!(Base::decode(7, &bytes), Some(base.clone()));
    assert_eq!(Base::decode(8, &bytes), None, "another node's original");
    let mut longer = bytes;
    longer.push(0);
    assert_eq!(Base::decode(7, &longer), None, "a trailing byte");
    let above = Base {
        head: Head {
            count: 1,
            sequence: 1,
            hash: [9; 32],
        },
        tail: Tail::default(),
        ..base
    };
    let late = Frame::link(Class::Bootstrap, 7, 2, 2, b"keys".to_vec(), [0; 32])
        .encode()
        .expect("encodes");
    assert_eq!(
        Base::decode(
            7,
            &Base {
                kept: vec![late],
                ..above
            }
            .encode()
        ),
        None,
        "a kept original above the base"
    );
}

#[test]
fn packed_segment_row_roundtrips_and_verifies_on_reopen_and_cut() {
    let (store, _held) = fixture::store("journal-v2-segment");
    let journal = fixture::run(Journal::open(Arc::clone(&store), 7)).expect("open");
    // Append a 3-entry group: packed into 1 v2 segment row at R1 covering node_seq 1..=3.
    let batch = [
        (Class::Transaction, 10, b"line-1".as_slice()),
        (Class::Transaction, 11, b"line-2".as_slice()),
        (Class::Access, 12, b"line-3".as_slice()),
    ];
    let committed = fixture::run(journal.append(&batch, &[])).expect("append batch");
    assert_eq!(committed, 3);
    assert_eq!(journal.sequence(), 3);

    // Random-access reads via `frames_at` work for full span and sub-ranges inside the segment.
    let mid = fixture::run(journal.frames_at(2, 2)).expect("mid");
    assert_eq!(mid.len(), 2);
    assert_eq!(
        (mid[0].node_seq, mid[0].body.as_slice()),
        (2, b"line-2".as_slice())
    );
    assert_eq!(
        (mid[1].node_seq, mid[1].body.as_slice()),
        (3, b"line-3".as_slice())
    );

    // A single-entry append after a v2 segment links cleanly via v1.
    let single = [(Class::Transaction, 13, b"line-4".as_slice())];
    assert_eq!(
        fixture::run(journal.append(&single, &[])).expect("single"),
        1
    );

    // Fresh reopen verifies full chain across v2 segment + v1 frame and rebuilds span index.
    let reopened = fixture::run(Journal::open(store, 7)).expect("reopen");
    let all = fixture::run(reopened.frames()).expect("frames");
    assert_eq!(all.len(), 4);
    for (idx, frame) in all.iter().enumerate() {
        assert_eq!(frame.node_seq, (idx as u64) + 1);
    }
    assert_eq!(all[0].body, b"line-1");
    assert_eq!(all[2].body, b"line-3");
    assert_eq!(all[3].body, b"line-4");

    // Reopened journal can also random-access inside the segment after `frames()` rebuilt spans.
    let one = fixture::run(reopened.frames_at(2, 1)).expect("one");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].body, b"line-2");
}

#[test]
fn fix1_decode_row_refuses_a_segment_longer_than_an_append() {
    let entries = vec![(Class::Transaction, 1u64, vec![7u8]); APPEND_MAX + 1];
    let (_, longest) = encode_segment(7, 1, &entries[1..], [0; 32]).expect("encodes");
    assert!(decode_row(&longest, 7).is_some());
    let (_, bytes) = encode_segment(7, 1, &entries, [0; 32]).expect("encodes");
    assert!(
        decode_row(&bytes, 7).is_none(),
        "no append writes more than APPEND_MAX entries in one row"
    );
}

#[test]
fn a_backlog_commits_many_segments_at_once_in_the_same_row_format() {
    let (store, held) = fixture::store("journal-multi-segment");
    let journal = fixture::run(Journal::open(Arc::clone(&store), 7)).expect("open");
    let batch: Vec<(Class, u64, [u8; 8])> = (0..1_100u64)
        .map(|n| (Class::Transaction, n, n.to_be_bytes()))
        .collect();
    let before = lock(&held).generation;
    assert_eq!(fixture::run(journal.append(&batch[..600], &[])), Ok(600));
    assert_eq!(lock(&held).generation, before + 1, "one atomic commit");
    let segments = || -> Vec<(u64, u64)> {
        let kept = lock(&held);
        let rows = kept.rows.values().filter_map(|row| decode_row(row, 7));
        rows.map(|(start, end, ..)| (start, end)).collect()
    };
    assert_eq!(segments(), [(1, 256), (257, 512), (513, 600)]);

    // An append whose answers are all lost is found again as the head of a longer one.
    lock(&held).lose = 3;
    assert!(fixture::run(journal.append(&batch[600..900], &[])).is_err());
    assert_eq!(fixture::run(journal.append(&batch[600..], &[])), Ok(300));
    assert_eq!(fixture::run(journal.append(&batch[900..], &[])), Ok(200));
    assert_eq!(
        segments()[3..],
        [(601, 856), (857, 900), (901, 1_100)],
        "no row holds more than 256 frames"
    );
    let across = fixture::run(journal.frames_at(255, 4)).expect("across two segments");
    let seqs: Vec<u64> = across.iter().map(|frame| frame.node_seq).collect();
    assert_eq!(seqs, [255, 256, 257, 258]);
    let reopened = fixture::run(Journal::open(store, 7)).expect("reopen");
    let all = fixture::run(reopened.frames()).expect("the chain verifies");
    let bodies: Vec<&[u8]> = all.iter().map(|frame| frame.body.as_slice()).collect();
    let sent: Vec<&[u8]> = batch.iter().map(|(_, _, body)| body.as_slice()).collect();
    assert_eq!(bodies, sent);
}

#[test]
fn a_large_backlog_commits_above_four_segments_in_one_append() {
    let (store, held) = fixture::store("journal-large-backlog");
    let journal = fixture::run(Journal::open(Arc::clone(&store), 9)).expect("open");
    let batch: Vec<(Class, u64, [u8; 8])> = (0..2_048u64)
        .map(|n| (Class::Transaction, n, n.to_be_bytes()))
        .collect();
    let before = lock(&held).generation;
    assert_eq!(fixture::run(journal.append(&batch, &[])), Ok(2_048));
    assert_eq!(lock(&held).generation, before + 1, "one atomic commit");
    let reopened = fixture::run(Journal::open(store, 9)).expect("reopen");
    assert_eq!(
        fixture::run(reopened.frames()).expect("verify").len(),
        2_048
    );
}

#[test]
fn tail_reads_verified_suffix_and_frames_at_probes_evicted_spans() {
    let (store, _held) = fixture::store("journal-tail-and-evicted-spans");
    let journal = fixture::run(Journal::open(Arc::clone(&store), 11)).expect("open");
    let batch: Vec<(Class, u64, [u8; 8])> = (0..1_024u64)
        .map(|n| (Class::Transaction, n, n.to_be_bytes()))
        .collect();
    assert_eq!(fixture::run(journal.append(&batch, &[])), Ok(1_024));

    // Simulate durable span eviction of the oldest segment (1..=256) and verify `frames_at` still reads it.
    {
        let mut selected = lock(&journal.selected);
        assert!(selected.spans.len() >= 2);
        selected.spans.drain(..1);
    }
    let old = fixture::run(journal.frames_at(250, 10)).expect("probes evicted span");
    let old_seqs: Vec<u64> = old.iter().map(|f| f.node_seq).collect();
    assert_eq!(old_seqs, (250..260).collect::<Vec<u64>>());

    // `tail` on a reopened journal reads the verified suffix without loading from position 1.
    let reopened = fixture::run(Journal::open(store, 11)).expect("reopen");
    let (whole, suffix) = fixture::run(reopened.tail(300)).expect("tail");
    assert!(!whole, "tail of 300 on 1024-frame journal is partial");
    assert!(suffix.len() >= 300);
    assert_eq!(suffix.last().map(|f| f.node_seq), Some(1_024));
    let (whole_all, all) = fixture::run(reopened.tail(2_048)).expect("whole tail");
    assert!(whole_all);
    assert_eq!(all.len(), 1_024);
}

#[test]
fn cached_trim_metadata_matches_frames_at_for_segments_and_singles() {
    let (store, _held) = fixture::store("journal-trim-cache-parity");
    let journal = fixture::run(Journal::open(Arc::clone(&store), 13)).expect("open");
    let batch: Vec<(Class, u64, [u8; 8])> = (0..300u64)
        .map(|n| (Class::Transaction, n, n.to_be_bytes()))
        .collect();
    assert_eq!(fixture::run(journal.append(&batch, &[])), Ok(300));
    let single = [(Class::Transaction, 301, 301u64.to_be_bytes())];
    assert_eq!(fixture::run(journal.append(&single, &[])), Ok(1));

    for pos in [1u64, 128, 256, 257, 300, 301] {
        let from_store = fixture::run(journal.frames_at(pos, 1))
            .expect("frames_at")
            .pop()
            .expect("frame");
        let cached = lock(&journal.selected).trim_at(pos);
        assert_eq!(cached, Some((from_store.node_seq, from_store.hash)));
    }

    // Reopen + `frames()` rebuilds trim metadata identically.
    let reopened = fixture::run(Journal::open(store, 13)).expect("reopen");
    assert_eq!(fixture::run(reopened.frames()).expect("frames").len(), 301);
    for pos in [1u64, 256, 257, 300, 301] {
        let from_store = fixture::run(reopened.frames_at(pos, 1))
            .expect("frames_at")
            .pop()
            .expect("frame");
        assert_eq!(
            lock(&reopened.selected).trim_at(pos),
            Some((from_store.node_seq, from_store.hash))
        );
    }
}

#[test]
fn a_cut_whose_deletes_fail_is_made_and_deletes_later() {
    use busbar_plugin_sdk::fail::{refused, Fail};

    let (store, held) = fixture::store("journal-cut-deletes-refused");
    let journal = fixture::run(Journal::open(store, 7)).expect("open");
    for n in 1..=20u64 {
        let single = [(Class::Transaction, n, n.to_be_bytes())];
        assert_eq!(fixture::run(journal.append(&single, &[])), Ok(1));
    }
    let mut commits = 0;
    lock(&held).on_commit = Some(Box::new(move |_| {
        commits += 1;
        (commits > 1).then(|| Err(Fail::refused_because(refused::R_DENIED, "read-only")))
    }));
    let cut = fixture::run(journal.cut(10, Tail::default()));
    assert_eq!(cut, Ok(true), "the base row is stored");
    assert_eq!(journal.base(), 10);
    assert!(journal.has_pending_deletes());
    lock(&held).on_commit = None;
    assert_eq!(fixture::run(journal.delete_below()), Ok(()));
    assert!(!journal.has_pending_deletes());
}
