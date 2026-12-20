// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The retained audit heads (`busbar.audit.heads.v1`), pinned to rc1's (persistence/journal/audit_heads.rs): the
//! tip and sample rows, the whole-series rule, the hourly sampling, and the head a journaled line carries.

use super::*;

fn head(seq: u64, wall: u64) -> Anchor {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&seq.to_be_bytes());
    Anchor {
        seq,
        hash: Hash::Digest(bytes),
        signature: None,
        key_id: None,
        wall,
    }
}

#[test]
fn rows_round_trip_and_refuse_trailing_or_foreign_bytes() {
    let signed = Anchor {
        signature: Some("ab".repeat(64)),
        key_id: Some("0123456789abcdef".into()),
        ..head(7, 1_700_000_000)
    };
    let sample = encode_sample(&signed).expect("encodes");
    assert_eq!(&sample[..8], b"BBAHSMP1");
    assert_eq!(sample[8..16], 7u64.to_le_bytes());
    assert_eq!(sample[16..24], 1_700_000_000u64.to_le_bytes());
    assert_eq!(sample[24..26], [1, 64]);
    assert_eq!(decode_sample(&sample), Some(signed.clone()));
    let checkpoint = Checkpoint {
        tip: signed,
        last_sample_seq: 3,
        last_sample_wall: 1_699_990_000,
        samples: 2,
    };
    let raw = encode_checkpoint(&checkpoint).expect("encodes");
    assert!(raw.len() <= 512);
    assert_eq!(&raw[..8], b"BBAHTIP1");
    assert_eq!(decode_checkpoint(&raw), Some(checkpoint));
    let mut longer = raw.clone();
    longer.push(0);
    assert_eq!(decode_checkpoint(&longer), None);
    assert_eq!(decode_sample(&raw), None, "a checkpoint is not a sample");
    assert_eq!(
        encode_sample(&Anchor {
            hash: Hash::Text("a".repeat(65)),
            ..head(1, 0)
        }),
        None,
        "a head wider than a row"
    );
    assert_eq!(Hash::Digest([2; 32]), Hash::Text("02".repeat(32)));
}

#[test]
fn a_retained_series_must_be_whole() {
    let samples = vec![head(1, 0), head(5, SAMPLE_SECONDS)];
    let checkpoint = Checkpoint {
        tip: head(9, SAMPLE_SECONDS + 10),
        last_sample_seq: 5,
        last_sample_wall: SAMPLE_SECONDS,
        samples: 2,
    };
    assert!(whole(&checkpoint, &samples));
    assert!(!whole(&checkpoint, &samples[1..]), "a lost sample");
    let close = vec![head(1, 0), head(5, SAMPLE_SECONDS - 1)];
    assert!(!whole(
        &Checkpoint {
            last_sample_wall: SAMPLE_SECONDS - 1,
            ..checkpoint
        },
        &close
    ));
}

#[test]
fn the_first_head_and_one_an_hour_later_are_samples() {
    let mut fold = Fold::new(None);
    fold.record(head(1, 100));
    fold.record(head(2, 110));
    fold.record(head(2, 5_000));
    fold.record(head(3, 100 + SAMPLE_SECONDS));
    let checkpoint = fold.current.clone().expect("a tip");
    assert_eq!(
        fold.samples,
        vec![head(1, 100), head(3, 100 + SAMPLE_SECONDS)]
    );
    assert_eq!(checkpoint.tip, head(3, 100 + SAMPLE_SECONDS));
    assert_eq!(checkpoint.samples, 2);
    assert!(whole(&checkpoint, &fold.samples));
}

#[test]
fn a_journaled_link_line_anchors_its_seq_fingerprint_and_wall() {
    let mut w = super::super::body::Writer::default();
    w.text("audit.link_line.v1");
    w.text("busbar.audit.link.v1");
    w.num(5);
    w.bytes(&[1; 32]);
    w.bytes(&[2; 32]);
    w.num(9_000);
    w.text("principal");
    w.text("vk_1");
    w.num(1);
    w.num(0);
    w.text("data");
    for _ in 0..4 {
        w.num(0);
    }
    w.num(77);
    w.num(0);
    w.num(7);
    let body = w.finish();
    assert_eq!(
        head_of(&body),
        Some((
            7,
            Anchor {
                hash: Hash::Digest([2; 32]),
                ..head(5, 77)
            }
        ))
    );
    let (mut by_frame, mut by_head) = (Fold::new(None), Fold::new(None));
    by_frame.frames(7, [(Class::Transaction, body.as_slice())]);
    by_head.record_head(
        7,
        Head {
            node: 7,
            seq: 5,
            hash: [2; 32],
            wall: 77,
        },
    );
    assert_eq!(by_frame.current, by_head.current);
    assert_eq!(by_frame.samples, by_head.samples);
    assert_eq!(head_of(b"not an audit body"), None);
}
