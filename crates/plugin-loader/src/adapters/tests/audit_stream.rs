// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row 21 (designer 2 14:00 (a)-(h), Q5 14:18): an exporter declares the audit stream at describe, and only an
//! acknowledgement that repeats the batch's (node, last, last line hash) is durable.

use crate::adapters::export::{
    audit_answer, audit_fits, audit_sendable, decode_describe, trusted_audit_heads,
};
use busbar_plugin_abi::export::{
    tag, AuditBatchRec, AuditBoundsRec, AuditMarkRec, M_DELIVER, M_RENDER, STREAM_LOGS,
};
use busbar_plugin_abi::fail::CallError;
use busbar_plugin_abi::records::{record_size, RecErr, Records, Reply, Writer as _};
use busbar_ports::codec::export::AuditReply;
use busbar_ports::export::{
    AuditAnswer, AuditBatch, AuditBounds, AuditError, AuditMark, NotDurable, Unsendable,
};
use busbar_ports::PortError;

const LINES: [&[u8]; 3] = [b"{\"seq\":5}", b"{\"seq\":6}", b"{\"seq\":7}"];

fn batch() -> AuditBatch<'static> {
    AuditBatch {
        node: node(7),
        first: 5,
        last: 7,
        prev_hash: [4; 32],
        last_hash: [9; 32],
        lines: &LINES,
    }
}

/// The 128-bit stable node identity numbered `n` (W2).
fn node(n: u64) -> [u8; 16] {
    u128::from(n).to_be_bytes()
}

fn mark(n: u64, position: u64, fill: u8) -> AuditMark {
    AuditMark {
        node: node(n),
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

// ---- designer 2A 15:27, row 21 W2-W5, W8 ----

/// W2: the chain is keyed by the ONE stable node identity (NODE-IDENTITY, zero/node-identity 9d343b488f: 128
/// random bits) at its full width, never a second truncated form.
#[test]
fn the_audit_node_is_the_full_width_stable_node_identity() {
    assert_eq!(core::mem::size_of_val(&batch().node), 16);
    assert_eq!(core::mem::size_of_val(&mark(7, 1, 1).node), 16);
    assert_eq!(core::mem::size_of::<AuditBatchRec>(), 16 + 8 + 8 + 32 + 32);
    assert_eq!(core::mem::size_of::<AuditMarkRec>(), 16 + 8 + 32);
}

/// W3: a gap head at or past the batch's first position is ahead of what core sent (a plugin-driven skip).
#[test]
fn a_gap_head_at_or_ahead_of_the_batch_is_a_fault() {
    let b = batch();
    for position in [5, 6, 7, 8, u64::MAX] {
        assert_eq!(
            audit_answer(&b, AuditReply::Gap(mark(7, position, 2)), 0),
            Err(RecErr::Size),
            "{position}"
        );
    }
}

/// W3: a gap head is valid only strictly behind the predecessor; at the predecessor with another hash it forks.
#[test]
fn a_gap_head_at_the_predecessor_with_another_hash_is_a_fault() {
    assert_eq!(
        audit_answer(&batch(), AuditReply::Gap(mark(7, 4, 3)), 0),
        Err(RecErr::Size)
    );
}

/// W3: position 0 means the sink holds nothing, so only with the all-zero hash.
#[test]
fn a_gap_head_at_position_zero_holds_nothing() {
    let b = batch();
    assert_eq!(
        audit_answer(&b, AuditReply::Gap(mark(7, 0, 1)), 0),
        Err(RecErr::Size)
    );
    assert_eq!(
        audit_answer(&b, AuditReply::Gap(mark(7, 0, 0)), 0),
        Ok(AuditAnswer::Gap(mark(7, 0, 0)))
    );
}

/// W3, (c): a sink that already holds the batch whole states (last, last_hash): that is the acknowledgement.
#[test]
fn a_gap_head_equal_to_the_batch_end_is_an_ack() {
    assert_eq!(
        audit_answer(&batch(), AuditReply::Gap(mark(7, 7, 9)), 0),
        Ok(AuditAnswer::Durable)
    );
}

/// W4 (ruling 15:06): core reads a file sink's head itself; a file sink (a bound destination, APPEND form) that
/// states AUDIT_HEAD at open is a fault, never a trusted head. A remote sink states its own.
#[test]
fn a_file_sink_that_states_a_head_at_open_is_a_fault() {
    let heads = vec![mark(7, 41, 1)];
    assert_eq!(trusted_audit_heads(heads.clone(), 1), Err(RecErr::Size));
    assert_eq!(trusted_audit_heads(Vec::new(), 1), Ok(Vec::new()));
    assert_eq!(trusted_audit_heads(heads.clone(), 0), Ok(heads));
}

/// W5: the largest batch D_AUDIT states must fit the instance's request buffer framed (the AUDIT_BATCH record,
/// and per line its record head and at most 7 padding bytes), else every batch fails for ever.
#[test]
fn d_audit_bounds_must_fit_the_instance_request_buffer() {
    let bounds = AuditBounds {
        max_bytes: 1 << 20,
        max_lines: 2048,
    };
    let head = record_size(core::mem::size_of::<AuditBatchRec>()).unwrap();
    let per_line = record_size(1).unwrap() - 1;
    let worst = head + 2048 * per_line + (1 << 20);
    assert!(!audit_fits(bounds, worst - 1));
    assert!(audit_fits(bounds, worst));
    let huge = AuditBounds {
        max_bytes: u64::MAX,
        max_lines: 2,
    };
    assert!(!audit_fits(huge, usize::MAX));
}

/// W8: a batch core built wrong is its own error, which the caller never resends as it is; a call that did not
/// answer is the resendable one.
#[test]
fn a_batch_core_built_wrong_is_a_distinct_error_never_resent() {
    let bounds = AuditBounds {
        max_bytes: 1 << 20,
        max_lines: 16,
    };
    assert!(audit_sendable(&batch(), bounds).is_ok());
    let torn = AuditBatch { last: 8, ..batch() };
    let e = audit_sendable(&torn, bounds).unwrap_err();
    assert!(
        matches!(e, AuditError::Unsendable(Unsendable::NotContiguous)),
        "{e:?}"
    );
    assert!(!e.resend());
    let few = AuditBounds {
        max_bytes: 1 << 20,
        max_lines: 2,
    };
    assert!(matches!(
        audit_sendable(&batch(), few),
        Err(AuditError::Unsendable(Unsendable::PastBounds))
    ));
    let small = AuditBounds {
        max_bytes: 8,
        max_lines: 16,
    };
    assert!(matches!(
        audit_sendable(&batch(), small),
        Err(AuditError::Unsendable(Unsendable::PastBounds))
    ));
    assert!(AuditError::Port(PortError::Call(CallError::NotDeclared)).resend());
}
