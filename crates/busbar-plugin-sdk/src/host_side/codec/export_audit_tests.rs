// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row 21 (designer 2 14:00 (a)-(h), Q5 14:18): the audit batch and its answers round trip, and every answer
//! grammar break is a `RecErr`.

use crate::kinds::export::export::{AuditBoundsRec, CUSTODY_ACCEPTED};
use crate::records::{InstanceRec, Reply};

use super::*;

fn lines() -> [&'static [u8]; 3] {
    [
        br#"{"node":7,"seq":5,"kind":"unit","hash":"aa"}"#,
        br#"{"node":7,"seq":6,"kind":"row","hash":"bb"}"#,
        br#"{"node":7,"seq":7,"kind":"stamp","hash":"cc"}"#,
    ]
}

fn mark(n: u64, position: u64, fill: u8) -> AuditMark {
    AuditMark {
        node: node(n),
        position,
        hash: [fill; 32],
    }
}

fn reply_of(reply: &AuditReply<'_>) -> Reply {
    let mut w = Reply::new();
    encode_audit_reply(&mut w, reply).unwrap();
    w
}

#[test]
fn an_audit_batch_round_trips_and_encodes_to_the_same_bytes_every_time() {
    let lines = lines();
    let batch = AuditBatch {
        node: node(7),
        first: 5,
        last: 7,
        prev_hash: [4; 32],
        last_hash: [9; 32],
        lines: &lines,
    };
    let mut once = Reply::new();
    encode_audit_batch(&mut once, &batch).unwrap();
    let mut again = Reply::new();
    encode_audit_batch(&mut again, &batch).unwrap();
    assert_eq!(
        once.as_bytes(),
        again.as_bytes(),
        "a retry sends the same bytes"
    );
    let (head, decoded) = decode_audit_batch(Records::new(once.as_bytes())).unwrap();
    assert_eq!(
        (
            head.node,
            head.first,
            head.last,
            head.prev_hash,
            head.last_hash
        ),
        (node(7), 5, 7, [4; 32], [9; 32])
    );
    assert_eq!(decoded, lines.to_vec());
}

#[test]
fn a_batch_whose_positions_do_not_match_its_lines_does_not_decode() {
    let lines = lines();
    for (first, last) in [(5, 8), (5, 6), (0, 2)] {
        let mut w = Reply::new();
        encode_audit_batch(
            &mut w,
            &AuditBatch {
                node: node(7),
                first,
                last,
                prev_hash: [0; 32],
                last_hash: [0; 32],
                lines: &lines,
            },
        )
        .unwrap();
        assert!(
            decode_audit_batch(Records::new(w.as_bytes())).is_err(),
            "{first}..={last}"
        );
    }
    // Lines without the head, and a head with no line.
    let mut w = Reply::new();
    encode_batch(&mut w, &lines).unwrap();
    assert!(decode_audit_batch(Records::new(w.as_bytes())).is_err());
    let mut w = Reply::new();
    encode_audit_batch(
        &mut w,
        &AuditBatch {
            node: node(7),
            first: 1,
            last: 1,
            prev_hash: [0; 32],
            last_hash: [0; 32],
            lines: &[],
        },
    )
    .unwrap();
    assert!(decode_audit_batch(Records::new(w.as_bytes())).is_err());
}

#[test]
fn each_audit_answer_kind_round_trips() {
    let kinds = [
        AuditReply::Ack(mark(7, 7, 9)),
        AuditReply::Append {
            dest: 1,
            tail: &[],
            ack: mark(7, 7, 9),
        },
        AuditReply::Gap(mark(7, 3, 2)),
        AuditReply::NotDurable,
    ];
    for kind in kinds {
        let w = reply_of(&kind);
        assert_eq!(audit_reply(Records::new(w.as_bytes())).unwrap(), kind);
    }
}

#[test]
fn an_audit_answer_outside_its_grammar_is_a_record_error() {
    let ack = mark(7, 7, 9);
    // No outcome at all.
    assert_eq!(audit_reply(Records::new(&[])), Err(RecErr::Truncated));
    // Two outcomes.
    let mut w = reply_of(&AuditReply::Ack(ack));
    w.put(tag::AUDIT_NOT_DURABLE, &[]).unwrap();
    assert!(audit_reply(Records::new(w.as_bytes())).is_err());
    // APPEND before anything but AUDIT_ACK, and APPEND alone.
    let mut w = Reply::new();
    w.put_pod_tail(tag::APPEND, &AppendRec { dest: 1, _r: 0 }, b"")
        .unwrap();
    let alone = w.as_bytes().to_vec();
    assert_eq!(audit_reply(Records::new(&alone)), Err(RecErr::Truncated));
    w.put_pod(tag::AUDIT_GAP, &mark_rec(&mark(7, 3, 2)))
        .unwrap();
    assert!(audit_reply(Records::new(w.as_bytes())).is_err());
    // The plain export ACK and CUSTODY are not audit answers.
    let mut w = Reply::new();
    w.put_pod(tag::ACK, &Ack { accepted: 3 }).unwrap();
    assert_eq!(
        audit_reply(Records::new(w.as_bytes())),
        Err(RecErr::Unknown(tag::ACK))
    );
    let mut w = reply_of(&AuditReply::Ack(ack));
    w.put_pod(
        tag::CUSTODY,
        &CustodyRec {
            level: CUSTODY_ACCEPTED,
            recheck_s: 0,
        },
    )
    .unwrap();
    assert!(audit_reply(Records::new(w.as_bytes())).is_err());
    // NOT_DURABLE carries no text; a short ACK is not an ACK.
    let mut w = Reply::new();
    w.put(tag::AUDIT_NOT_DURABLE, b"disk full at /var/log")
        .unwrap();
    assert_eq!(audit_reply(Records::new(w.as_bytes())), Err(RecErr::Size));
    let mut w = Reply::new();
    w.put(tag::AUDIT_ACK, &[0; 16]).unwrap();
    assert_eq!(audit_reply(Records::new(w.as_bytes())), Err(RecErr::Size));
}

fn bounds(max_bytes: u64, max_lines: u32, r: u32) -> Reply {
    let mut w = Reply::new();
    w.put_pod(
        tag::D_AUDIT,
        &AuditBoundsRec {
            max_bytes,
            max_lines,
            _r: r,
        },
    )
    .unwrap();
    w
}

#[test]
fn d_audit_states_the_stream_and_its_bounds_once() {
    let w = bounds(1 << 20, 512, 0);
    assert_eq!(
        decode_audit_bounds(Records::new(w.as_bytes()), M_DELIVER).unwrap(),
        Some(AuditBounds {
            max_bytes: 1 << 20,
            max_lines: 512
        })
    );
    assert_eq!(
        decode_audit_bounds(Records::new(&[]), M_DELIVER).unwrap(),
        None
    );
    // Without M_DELIVER, twice, a reserved word set, no bytes, fewer than two lines.
    assert!(decode_audit_bounds(Records::new(w.as_bytes()), M_CONFIRM).is_err());
    let mut twice = bounds(1 << 20, 512, 0);
    twice
        .put_pod(
            tag::D_AUDIT,
            &AuditBoundsRec {
                max_bytes: 1,
                max_lines: 2,
                _r: 0,
            },
        )
        .unwrap();
    assert!(decode_audit_bounds(Records::new(twice.as_bytes()), M_DELIVER).is_err());
    for bad in [bounds(1, 2, 1), bounds(0, 2, 0), bounds(1, 1, 0)] {
        assert!(decode_audit_bounds(Records::new(bad.as_bytes()), M_DELIVER).is_err());
    }
}

/// An open answer: INSTANCE, then `heads` as AUDIT_HEAD, then the ceiling.
fn opened(heads: &[AuditMark]) -> Reply {
    let mut w = Reply::new();
    w.put_pod(generic::INSTANCE, &InstanceRec { inst: 1 })
        .unwrap();
    encode_audit_heads(&mut w, heads).unwrap();
    w.put_pod(
        tag::CUSTODY,
        &CustodyRec {
            level: CUSTODY_ACCEPTED,
            recheck_s: 0,
        },
    )
    .unwrap();
    w
}

#[test]
fn the_heads_stated_at_open_round_trip_beside_the_ceiling() {
    let heads = [mark(7, 41, 1), mark(8, 3, 2)];
    let w = opened(&heads);
    assert_eq!(
        audit_heads(Records::new(w.as_bytes()), true).unwrap(),
        heads
    );
    assert_eq!(
        ceiling(Records::new(w.as_bytes())).unwrap(),
        Some(CUSTODY_ACCEPTED)
    );
    // The settled grammar ends at the head run for an exporter, and refuses it for any other kind.
    assert!(
        crate::host_side::codec::settled::for_purpose(
            Records::new(w.as_bytes()),
            false,
            crate::types::KindCode::Export
        )
        .is_ok()
    );
    assert!(
        crate::host_side::codec::settled::for_purpose(
            Records::new(w.as_bytes()),
            false,
            crate::types::KindCode::Auth
        )
        .is_err()
    );
}

#[test]
fn heads_from_an_image_without_the_stream_or_out_of_rule_are_refused() {
    let heads = [mark(7, 41, 1)];
    assert!(audit_heads(Records::new(opened(&heads).as_bytes()), false).is_err());
    // One head per node; a node it holds nothing for is not stated.
    let twice = opened(&[mark(7, 41, 1), mark(7, 42, 2)]);
    assert!(audit_heads(Records::new(twice.as_bytes()), true).is_err());
    let empty = opened(&[mark(7, 0, 0)]);
    assert!(audit_heads(Records::new(empty.as_bytes()), true).is_err());
    // Nothing but the ceiling after the run.
    let mut late = Reply::new();
    late.put_pod(generic::INSTANCE, &InstanceRec { inst: 1 })
        .unwrap();
    encode_audit_heads(&mut late, &heads).unwrap();
    late.put_text(generic::TEXT, "late").unwrap();
    assert!(audit_heads(Records::new(late.as_bytes()), true).is_err());
    // At most AUDIT_HEADS_MAX.
    let many: Vec<AuditMark> = (1..=u64::from(AUDIT_HEADS_MAX) + 1)
        .map(|node| mark(node, 1, 1))
        .collect();
    let mut w = Reply::new();
    encode_audit_heads(&mut w, &many).unwrap();
    assert!(audit_heads(Records::new(w.as_bytes()), true).is_err());
}

/// The 128-bit stable node identity numbered `n`, as the wire carries it (W2).
fn node(n: u64) -> [u8; 16] {
    u128::from(n).to_be_bytes()
}

/// Row 21 W6 (designer 2A 15:27): a batch and an answer Debug-print counts and positions only, never a line
/// body (subjects, key ids) or a tail.
#[test]
fn an_audit_batch_and_its_answers_debug_print_counts_and_positions_only() {
    let lines = lines();
    let batch = AuditBatch {
        node: node(7),
        first: 5,
        last: 7,
        prev_hash: [4; 32],
        last_hash: [9; 32],
        lines: &lines,
    };
    let bytes: usize = lines.iter().map(|line| line.len()).sum();
    let printed = format!("{batch:?}");
    assert_eq!(
        printed,
        format!("AuditBatch {{ first: 5, last: 7, lines: 3, bytes: {bytes} }}")
    );
    for line in lines {
        assert!(!printed.contains(&format!("{line:?}")));
    }
    let ack = mark(7, 7, 9);
    assert_eq!(format!("{:?}", AuditReply::Ack(ack)), "Ack { position: 7 }");
    assert_eq!(
        format!(
            "{:?}",
            AuditReply::Append {
                dest: 1,
                tail: b"secret",
                ack
            }
        ),
        "Append { dest: 1, tail: 6, position: 7 }"
    );
    assert_eq!(
        format!("{:?}", AuditReply::Gap(mark(7, 3, 2))),
        "Gap { position: 3 }"
    );
    assert_eq!(format!("{:?}", AuditReply::NotDurable), "NotDurable");
}
