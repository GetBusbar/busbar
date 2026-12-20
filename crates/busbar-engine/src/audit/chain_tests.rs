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
        ..Sealed::default()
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
        ..Sealed::default()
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
    chain.pending_bytes = bytes_of(&chain.pending);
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
    for _ in 0..3 {
        chain.unqueue();
    }
    assert_eq!(chain.pending_bytes, bytes_of(&chain.pending));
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

#[test]
fn fused_link_unit_matches_unit_content_and_publish_byte_for_byte() {
    let cases = [
        (
            End::Completed,
            None,
            None,
            None,
            None,
            None,
            200u16,
            0u32,
            0u64,
        ),
        (
            End::Completed,
            Some("bbk_1"),
            Some("team-a"),
            Some("pool-1"),
            Some("gpt-4o"),
            Some("openai"),
            200,
            1,
            300,
        ),
        (
            End::Refused("denied"),
            Some("bbk_2"),
            None,
            None,
            None,
            None,
            403,
            0,
            0,
        ),
        (
            End::Refused("not_found"),
            None,
            None,
            Some("p"),
            None,
            None,
            404,
            0,
            0,
        ),
        (
            End::Refused("rate_limited"),
            Some("bbk_3"),
            Some("g"),
            None,
            None,
            None,
            429,
            0,
            0,
        ),
        (
            End::Refused("budget"),
            Some("bbk_3"),
            Some("g"),
            None,
            None,
            None,
            402,
            0,
            0,
        ),
        (
            End::Refused("other"),
            None,
            None,
            None,
            None,
            None,
            502,
            1,
            0,
        ),
        (
            End::Failed,
            None,
            None,
            Some("p"),
            Some("m"),
            Some("prov"),
            0,
            2,
            0,
        ),
        (
            End::CallerGone,
            Some("bbk_4"),
            None,
            None,
            Some("m"),
            None,
            200,
            1,
            128,
        ),
        (End::CallerGone, None, None, None, None, None, 0, 1, 0),
    ];
    let mut chain = Chain::default();
    let node = 0x1122_3344_5566_7788u64;
    for (idx, (end, key, group, named, member, provider, status, attempts, body_bytes)) in
        cases.into_iter().enumerate()
    {
        let seq = (idx as u64) + 1;
        let prev = chain.head;
        let linked_ms = 1_700_000_000_000 + seq * 1_000;
        let mut unit = Unit {
            request_id: 100 + seq,
            arrived_ms: linked_ms - 15,
            instance: if idx == 0 {
                ADMIN.to_owned()
            } else {
                "llm".to_owned()
            },
            key: key.map(str::to_owned),
            group: group.map(str::to_owned),
            named: named.map(str::to_owned),
            member: member.map(str::to_owned),
            provider: provider.map(str::to_owned),
            status,
            attempts,
            total_us: 420 + seq,
            body_bytes,
            end,
            ..Unit::default()
        };
        if idx % 2 == 1 {
            unit.classes.push(("input_tokens".to_owned(), 12_500_000));
            unit.classes.push(("output_tokens".to_owned(), 3_000_000));
        }
        let sealed = Sealed {
            seq,
            unit,
            fee_count: u32::try_from(idx % 3).unwrap_or(0),
            ..Sealed::default()
        };
        // Golden reference: old unit_content + publish(&content, false) + header.
        let ref_content = unit_content(&sealed, node);
        let (ref_f, ref_wall) = publish(&ref_content, false).expect("reference publish");
        let ref_line = ref_f.link(linked_ms, seq, &prev, ref_wall);
        let mut ref_w = Writer::default();
        ref_w.text(body::LINK_TAG);
        ref_w.text(LINK_V1);
        ref_w.num(seq);
        ref_w.bytes(&prev);
        ref_w.bytes(&ref_line.hash);
        ref_w.num(linked_ms);
        let mut ref_frame = ref_w.finish();
        ref_frame.extend_from_slice(&ref_content);

        chain.link_unit(&sealed, node, linked_ms);
        let got = chain.lines.back().expect("linked line");
        assert_eq!(got.hash, ref_line.hash, "case {idx}: hash mismatch");
        assert_eq!(got.wall, ref_line.wall, "case {idx}: wall mismatch");
        assert_eq!(
            got.body.as_ref(),
            ref_frame.as_slice(),
            "case {idx}: body mismatch"
        );
        assert!(
            recomputes(&got.body, got.at),
            "case {idx}: recomputes failed"
        );
    }
}

/// An audit sink whose receiver the test reads.
fn sink(
    name: &str,
) -> (
    Arc<crate::export::AuditSink>,
    tokio::sync::mpsc::Receiver<crate::export::AuditEvent>,
) {
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    (Arc::new(crate::export::AuditSink::new(name, tx)), rx)
}

#[test]
fn the_boot_certificate_line_is_exported_as_the_first_position() {
    let node = Node::default();
    let (sink, mut rx) = sink("cert_export");
    node.ledger().set_audit_sink(Some(sink));
    crate::journal::fixture::run(bind(&node, 1_000, None)).expect("the audit keys bind");
    let ev = rx
        .try_recv()
        .expect("the certificate line reaches the audit exporter");
    assert_eq!((ev.seq, ev.prev_hash), (1, [0; 32]));
    assert_eq!(ev.hash, node.ledger().state().chain.head);
}

#[test]
fn a_line_the_full_journal_refuses_never_resends_the_previous_position() {
    let (ledger, _held) = kept("pending-cap-export");
    let (sink, mut rx) = sink("cap_export");
    ledger.set_audit_sink(Some(sink));
    ledger.seal(Unit::default());
    assert_eq!(rx.try_recv().expect("the first line is exported").seq, 1);
    {
        let filler: Arc<[u8]> = Arc::from([]);
        let mut state = ledger.state();
        let full = (0..HELD_MOST.0).map(|_| (Class::Transaction, 0, Arc::clone(&filler)));
        state.chain.pending.extend(full);
        state.chain.pending_bytes = bytes_of(&state.chain.pending);
    }
    ledger.seal(Unit::default());
    assert!(
        rx.try_recv().is_err(),
        "a unit the journal refused must not export the previous position again"
    );
}

#[test]
fn prune_live_use_evicts_expired_windows_and_audit_keys_page_includes_next_cursor() {
    // M8: expired minute/day windows are pruned while active windows and lifetime 0 survive.
    let mut live_use = super::super::UseIndex::new();
    let u = super::super::money::Use {
        bucket: "g@minute".into(),
        window: 60,
        lane: "llm\u{1f}m".into(),
        counter: super::super::money::Counter::Requests,
        era: String::new(),
    };
    live_use
        .entry("g@minute".into())
        .or_default()
        .entry(60)
        .or_default()
        .insert(u.clone(), 1);
    live_use
        .entry("g@minute".into())
        .or_default()
        .entry(1_020)
        .or_default()
        .insert(
            super::super::money::Use {
                window: 1_020,
                ..u.clone()
            },
            1,
        );
    live_use
        .entry("vk_1".into())
        .or_default()
        .entry(0)
        .or_default()
        .insert(
            super::super::money::Use {
                bucket: "vk_1".into(),
                window: 0,
                ..u
            },
            1,
        );
    prune_live_use(&mut live_use, &[0], &[], 1_050);
    assert!(
        !live_use["g@minute"].contains_key(&60),
        "expired minute window must be pruned"
    );
    assert!(
        live_use["g@minute"].contains_key(&1_020),
        "active minute window must stay"
    );
    assert!(
        live_use["vk_1"].contains_key(&0),
        "lifetime window 0 must stay"
    );

    // M7: audit_keys_page returns next_cursor field and honors after filter.
    let node = Node::default();
    crate::journal::fixture::run(bind(&node, 1_000, None)).expect("bind");
    let page = node.ledger().audit_keys_page(200, None);
    assert!(page.contains(r#""next_cursor":null"#), "{page}");
    let after_end = node.ledger().audit_keys_page(200, Some("zzzz"));
    assert!(
        after_end.contains(r#""items":[]"#) && after_end.contains(r#""next_cursor":null"#),
        "{after_end}"
    );
}

#[test]
fn typed_pending_heads_match_frame_fold_and_idle_tick_is_noop() {
    let (ledger, _held) = kept("typed-heads-idle");
    assert!(ledger.notary_idle());
    let mut u = Unit {
        key: Some("vk_1".into()),
        status: 200,
        arrived_ms: 1_700_000_000_000,
        classes: vec![("input".into(), 12_500_000)],
        ..Unit::default()
    };
    ledger.seal(u.clone());
    assert!(!ledger.notary_idle());
    let mut run = Vec::new();
    let (rows_typed, next_typed) = ledger.state().chain.group_with_heads(ledger.node, &mut run);
    let mut fold = super::super::heads::Fold::new(None);
    fold.frames(ledger.node, run.iter().map(|(c, _, b)| (*c, b.as_ref())));
    let (rows_parsed, _) = fold
        .finish(ledger.node, None)
        .expect("fold produces tip + initial sample");
    assert_eq!(rows_typed.len(), rows_parsed.len());
    for (a, b) in rows_typed.iter().zip(&rows_parsed) {
        assert_eq!(
            (a.namespace, &a.key, &a.expected, &a.value),
            (b.namespace, &b.key, &b.expected, &b.value)
        );
    }
    assert!(next_typed.is_some());
    assert!(crate::journal::fixture::run(ledger.flush()));
    // Mark stamped to simulate idle post-stamp state.
    {
        let mut s = ledger.state();
        s.chain.stamped = s.chain.seq;
    }
    assert!(ledger.notary_idle());
    u.request_id = 2;
    ledger.seal(u);
    assert!(!ledger.notary_idle());
}
