// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row 21 (designer 2 14:00 (a)-(h), Q5 14:18): an exporter declares the audit stream at describe, and only an
//! acknowledgement that repeats the batch's (node, last, last line hash) is durable.

use crate::adapters::export::{audit_answer, decode_describe};
use busbar_plugin_abi::export::{tag, AuditBoundsRec, M_DELIVER, M_RENDER, STREAM_LOGS};
use busbar_plugin_abi::records::{RecErr, Records, Reply, Writer as _};
use busbar_ports::codec::export::AuditReply;
use busbar_ports::export::{AuditAnswer, AuditBatch, AuditBounds, AuditMark, NotDurable};

const LINES: [&[u8]; 3] = [b"{\"seq\":5}", b"{\"seq\":6}", b"{\"seq\":7}"];

fn batch() -> AuditBatch<'static> {
    AuditBatch {
        node: 7,
        first: 5,
        last: 7,
        prev_hash: [4; 32],
        last_hash: [9; 32],
        lines: &LINES,
    }
}

fn mark(node: u64, position: u64, fill: u8) -> AuditMark {
    AuditMark {
        node,
        position,
        hash: [fill; 32],
    }
}

fn describe(audit: Option<AuditBoundsRec>) -> Reply {
    let mut r = Reply::new();
    r.put(tag::D_STREAMS, &[STREAM_LOGS as u8]).unwrap();
    if let Some(bounds) = audit {
        r.put_pod(tag::D_AUDIT, &bounds).unwrap();
    }
    r
}

#[test]
fn an_exporter_declares_the_audit_stream_with_its_bounds_at_describe() {
    let stated = AuditBoundsRec {
        max_bytes: 4 << 20,
        max_lines: 2048,
        _r: 0,
    };
    let r = describe(Some(stated));
    let described = decode_describe(Records::new(r.as_bytes()), M_DELIVER, 0).expect("accepted");
    assert_eq!(
        described.audit,
        Some(AuditBounds {
            max_bytes: 4 << 20,
            max_lines: 2048
        })
    );
    // D_AUDIT is not a D_STREAMS id: the projection mask is unchanged.
    assert_eq!(described.streams, 1 << STREAM_LOGS);
    let plain = describe(None);
    let described =
        decode_describe(Records::new(plain.as_bytes()), M_DELIVER, 0).expect("accepted");
    assert_eq!(
        described.audit, None,
        "no D_AUDIT: never an audit destination"
    );
    // Only an image that delivers can carry it.
    assert!(decode_describe(Records::new(r.as_bytes()), M_RENDER, 0).is_err());
}

#[test]
fn a_matching_ack_is_durable() {
    let b = batch();
    assert_eq!(
        audit_answer(&b, AuditReply::Ack(mark(7, 7, 9)), 0),
        Ok(AuditAnswer::Durable)
    );
}

#[test]
fn a_mismatched_ack_is_not_treated_as_durable() {
    let b = batch();
    // Wrong last line hash, wrong last position, wrong node: each a fault of the instance, never durable.
    for wrong in [mark(7, 7, 8), mark(7, 6, 9), mark(8, 7, 9)] {
        let judged = audit_answer(&b, AuditReply::Ack(wrong), 1);
        assert_eq!(judged, Err(RecErr::Size), "{wrong:?}");
        let appended = audit_answer(
            &b,
            AuditReply::Append {
                dest: 1,
                tail: &[],
                ack: wrong,
            },
            1,
        );
        assert_eq!(appended, Err(RecErr::Size), "{wrong:?}");
    }
}

#[test]
fn a_file_sink_append_names_a_bound_destination_and_stores_the_lines_verbatim() {
    let b = batch();
    let ack = mark(7, 7, 9);
    let append =
        |dest, tail: &'static [u8]| audit_answer(&b, AuditReply::Append { dest, tail, ack }, 2);
    assert_eq!(append(2, b""), Ok(AuditAnswer::Append { dest: 2 }));
    assert!(append(0, b"").is_err());
    assert!(append(3, b"").is_err());
    assert!(
        append(1, b"{\"rewritten\":true}\n").is_err(),
        "the lines are opaque"
    );
}

#[test]
fn a_gap_states_another_head_of_the_same_node() {
    let b = batch();
    let held = mark(7, 3, 2);
    assert_eq!(
        audit_answer(&b, AuditReply::Gap(held), 0),
        Ok(AuditAnswer::Gap(held))
    );
    // The head the batch continues is no gap; another node's head answers nothing about this batch.
    assert!(audit_answer(&b, AuditReply::Gap(mark(7, 4, 4)), 0).is_err());
    assert!(audit_answer(&b, AuditReply::Gap(mark(8, 3, 2)), 0).is_err());
}

#[test]
fn not_durable_is_surfaced_as_such() {
    assert_eq!(
        audit_answer(&batch(), AuditReply::NotDurable, 0),
        Ok(AuditAnswer::NotDurable(NotDurable::Stated))
    );
}

#[test]
fn a_batch_names_its_acknowledgement_and_its_predecessor() {
    let b = batch();
    assert_eq!(b.acknowledged(), mark(7, 7, 9));
    assert_eq!(b.continues(), Some(mark(7, 4, 4)));
    let gap = AuditBatch { last: 8, ..b };
    assert_eq!(gap.continues(), None, "positions not one per line");
    let zero = AuditBatch {
        first: 0,
        last: 2,
        ..b
    };
    assert_eq!(zero.continues(), None, "positions start at 1");
}
