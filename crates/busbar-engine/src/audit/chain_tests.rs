// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The audit chain's journal bodies, pinned to rc1's (busbar-kernel-audit journal.rs, stamp.rs, notary_key.rs):
//! fields framed big-endian (text and bytes behind a u32 length, numbers in 8 bytes), and a unit's line read back
//! from its body to the same fingerprint and published text.

use super::*;
use crate::audit::Unit;

#[test]
fn audit_body_fields_are_framed_big_endian() {
    let mut w = super::super::body::Writer::default();
    w.text("ab");
    w.num(7);
    w.opt_text(None);
    w.opt_text(Some("c"));
    assert_eq!(
        w.finish(),
        [
            0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 1, 0, 0, 0, 1, b'c'
        ]
    );
}

#[test]
fn a_stamp_body_reads_back() {
    let stamp = super::super::body::StampBody {
        node: 7,
        from: 1,
        to: 3,
        fingerprint: [4; 32],
        kind: "live".to_owned(),
        sealer: 7,
        host: "h".to_owned(),
        every: 1,
        stamped_ms: 9,
        down_from_ms: 0,
        down_to_ms: 0,
        crypto: "software".to_owned(),
        sig_alg: "ed25519".to_owned(),
        key_id: "0123456789abcdef".to_owned(),
        key_cert: 2,
        signature: vec![5; 64],
    };
    let bytes = stamp.encode();
    assert_eq!(bytes[..4], 14u32.to_be_bytes());
    assert_eq!(&bytes[4..18], b"audit.stamp.v1");
    assert_eq!(bytes[18..26], 7u64.to_be_bytes());
    assert_eq!(super::super::body::StampBody::decode(&bytes), Some(stamp));
}

#[test]
fn a_unit_line_reads_back_from_its_journal_body() {
    let mut chain = Chain::default();
    let sealed = Sealed {
        seq: 1,
        unit: Unit {
            key: Some("vk_1".into()),
            status: 200,
            classes: vec![("input".into(), 3_000_000)],
            ..Unit::default()
        },
        fee_count: 1,
        costs: None,
    };
    chain.link_unit(&sealed, 7, 1_000);
    let (class, wall, body) = chain.pending.back().expect("the line is journaled");
    assert_eq!((*class, *wall), (crate::journal::Class::Transaction, 1));
    assert_eq!(body[..4], 18u32.to_be_bytes());
    assert_eq!(&body[4..22], b"audit.link_line.v1");
    let line = line_from_body(body, 1).expect("the body decodes");
    let held = chain.line(1).expect("the line is held");
    assert_eq!(line.hash, held.hash);
    assert_eq!(&*line.rendered_text(), &*held.rendered_text());
}

/// A ledger whose journal is kept in a fixture store of its own.
pub(in crate::audit) fn kept(id: &str) -> (Arc<Ledger>, crate::journal::fixture::Held) {
    let (store, held) = crate::journal::fixture::store(id);
    let ledger = Ledger::new(Vec::new(), Vec::new());
    let journal = crate::journal::fixture::run(Journal::open(store, ledger.node));
    let journal = journal.expect("the journal opens");
    ledger.state().chain.limits = journal.limits();
    ledger.state().chain.durable = true;
    assert!(ledger.wal.set(Arc::new(journal)).is_ok());
    (Arc::new(ledger), held)
}

fn link(ledger: &Ledger) {
    let sealed = Sealed {
        seq: 1,
        unit: Unit::default(),
        fee_count: 0,
        costs: None,
    };
    let node = ledger.node;
    ledger.state().chain.link_unit(&sealed, node, 1_000);
}

/// `ledger`'s flush on a thread of its own; the answer says it ended.
fn flushing(ledger: &Arc<Ledger>) -> std::sync::mpsc::Receiver<()> {
    let (ended, hear) = std::sync::mpsc::channel();
    let ledger = Arc::clone(ledger);
    std::thread::spawn(move || {
        crate::journal::fixture::run(ledger.flush());
        let _ = ended.send(());
    });
    hear
}

const SOON: Duration = Duration::from_secs(30);

#[test]
fn a_frame_stays_pending_until_its_commit_answers() {
    let (ledger, held) = kept("flush-pending");
    link(&ledger);
    let (arrived, go) = lock(&held).hold();
    let ended = flushing(&ledger);
    arrived.recv_timeout(SOON).expect("the commit arrives");
    assert_eq!(
        ledger.state().chain.pending.len(),
        1,
        "a flush dropped now would lose the frame"
    );
    go.send(()).expect("the commit waits");
    ended.recv_timeout(SOON).expect("the flush ends");
    assert!(ledger.state().chain.pending.is_empty());
    assert_eq!(ledger.wal.get().map(|journal| journal.sequence()), Some(1));
}

#[test]
fn overlapping_flushes_commit_every_line_at_its_own_position() {
    let (ledger, held) = kept("flush-overlap");
    link(&ledger);
    let (arrived, go) = lock(&held).hold();
    let first = flushing(&ledger);
    arrived.recv_timeout(SOON).expect("the commit arrives");
    link(&ledger);
    let second = flushing(&ledger);
    // The second flush must wait for the first: given half a second to overtake it, it does not.
    let overtook = second.recv_timeout(Duration::from_millis(500)).is_ok();
    go.send(()).expect("the commit waits");
    first.recv_timeout(SOON).expect("the first flush ends");
    if !overtook {
        second.recv_timeout(SOON).expect("the second flush ends");
    }
    let journal = ledger.wal.get().expect("a journal");
    let frames = crate::journal::fixture::run(journal.frames_at(1, 2)).expect("frames");
    let lines: Vec<(u64, u64)> = frames
        .iter()
        .filter_map(|frame| Some((frame.node_seq, line_from_body(&frame.body, 0)?.seq)))
        .collect();
    assert_eq!(lines, [(1, 1), (2, 2)]);
    assert!(!overtook);
}

#[test]
fn a_tip_that_could_not_be_read_again_is_read_before_the_next_commit() {
    let (ledger, held) = kept("flush-stale-tip");
    let flush = || crate::journal::fixture::run(ledger.flush());
    link(&ledger);
    // The commit applies, with its tip, and every answer to it is lost.
    lock(&held).lose = 3;
    flush();
    assert_eq!(ledger.state().chain.pending.len(), 1);
    link(&ledger);
    // The journal's head is read (the first line is held), and the tip's read fails.
    lock(&held).reads.extend([false, true]);
    flush();
    assert_eq!(ledger.state().chain.pending.len(), 1);
    flush();
    assert!(ledger.state().chain.pending.is_empty());
    assert_eq!(ledger.wal.get().map(|journal| journal.sequence()), Some(2));
}

fn run_of(sizes: &[usize]) -> Vec<(Class, u64, Vec<u8>)> {
    sizes
        .iter()
        .map(|size| (Class::Access, 1, vec![7; *size]))
        .collect()
}

#[test]
fn a_run_is_staged_whole_or_refused_whole() {
    let mut chain = Chain {
        limits: (4, 1_000),
        ..Chain::default()
    };
    assert_eq!(chain.stage(run_of(&[10])), Some(1));
    assert_eq!(chain.stage(run_of(&[10, 10])), Some(3));
    assert_eq!(chain.stage(Vec::new()), None, "an empty run");
    assert_eq!(chain.stage(run_of(&[1; 5])), None, "over a commit's frames");
    // A frame's 160 header bytes count.
    assert_eq!(
        chain.stage(run_of(&[841])),
        None,
        "over a commit's bytes by one"
    );
    assert_eq!((chain.rows, chain.pending.len()), (3, 3));
    assert_eq!(chain.stage(run_of(&[840])), Some(4));
    chain.limits = (4, usize::MAX);
    assert_eq!(
        chain.stage(run_of(&[64 * 1024 * 1024])),
        None,
        "over the node's bytes"
    );
    chain.pending = run_of(&vec![0; 65_535])
        .into_iter()
        .map(|(c, w, b)| (c, w, std::sync::Arc::from(b)))
        .collect();
    assert_eq!(
        chain.stage(run_of(&[1, 1])),
        None,
        "over the node's records"
    );
    chain.sealed = true;
    assert_eq!(chain.stage(run_of(&[1])), None, "after the final page");
    assert_eq!(Chain::default().stage(run_of(&[1])), None, "no journal");
}

#[test]
fn a_commit_never_splits_a_staged_run_and_keeps_its_bounds() {
    let mut chain = Chain {
        limits: (4, 1_000),
        ..Chain::default()
    };
    for sizes in [&[1][..], &[1, 1], &[1, 1], &[1]] {
        assert!(chain.stage(run_of(sizes)).is_some());
    }
    assert_eq!(chain.group().len(), 3, "the third run would be split");
    chain.pending.drain(..3);
    assert_eq!(chain.group().len(), 3);
    chain.limits = (4, 400);
    assert_eq!(chain.group().len(), 2, "the third frame is over the bytes");
}

#[test]
fn a_confirm_dropped_at_its_deadline_loses_nothing() {
    let (ledger, held) = kept("confirm-dropped");
    link(&ledger);
    let (arrived, go) = lock(&held).hold();
    let first = flushing(&ledger);
    arrived.recv_timeout(SOON).expect("the commit arrives");
    let at = ledger.state().chain.stage(run_of(&[10, 10]));
    assert_eq!(at, Some(3));
    let due = Duration::from_millis(50);
    let dropped = crate::journal::fixture::run(carriers::within(due, ledger.confirm(3)));
    assert_eq!(dropped, None, "another driver commits");
    go.send(()).expect("the commit waits");
    first.recv_timeout(SOON).expect("the flush ends");
    assert_eq!(
        crate::journal::fixture::run(ledger.confirm(3)),
        Ok(()),
        "the run was kept"
    );
    assert!(ledger.state().chain.pending.is_empty());
    let bare = Ledger::new(Vec::new(), Vec::new());
    assert!(crate::journal::fixture::run(bare.confirm(1)).is_err());
}
