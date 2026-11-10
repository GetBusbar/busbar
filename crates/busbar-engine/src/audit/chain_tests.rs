// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Audit chain journal body encoding, page stamp, and published-line round-trip tests.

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
    assert!(
        ledger.state().chain.pending.is_empty(),
        "the writer takes the rows it commits off the ledger lock"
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
fn a_backlog_of_sized_bodies_commits_by_whole_segments_and_reads_back() {
    // A served request's line is about 690 bytes behind its 160-byte frame header.
    const BODY: usize = 690;
    let (ledger, held) = kept("whole-segments");
    for _ in 0..1_024 {
        assert!(ledger.state().chain.stage(run_of(&[BODY])).is_some());
    }
    let first = ledger.state().chain.group().len();
    assert!(first >= 256, "one commit carries only {first} lines");
    let journal = ledger.wal.get().expect("a journal");
    let (_, bytes) = journal.limits();
    assert!(
        bytes >= 3 * 256 * (BODY + HEADER),
        "a commit's {bytes} bytes do not hold several segments"
    );

    let before = lock(&held).generation;
    assert!(crate::journal::fixture::run(ledger.flush()));
    assert_eq!(journal.sequence(), 1_024);
    let commits = lock(&held).generation - before;
    assert!(commits <= 4, "{commits} commits for four segments");

    // A page of 64 positions over a segment's end reads two whole segments in one answer.
    let page = crate::journal::fixture::run(journal.frames_at(225, 64)).expect("the page reads");
    assert_eq!(page.len(), 64);
    assert!(page.iter().all(|frame| frame.body.len() == BODY));
}

#[test]
fn actual_access_lines_group_under_the_shipped_store_bound_and_read_back() {
    let (ledger, held) = kept("access-lines-store-bound");
    let mut expected = Vec::new();
    {
        let chain = &mut ledger.state().chain;
        for request_id in 1..=1_024 {
            let sealed = Sealed {
                unit: Unit {
                    request_id,
                    instance: "models".into(),
                    key: Some("vk_test".to_owned()),
                    group: Some("eng".to_owned()),
                    named: Some(Arc::from("chat")),
                    member: Some(Arc::from("gpt-4")),
                    provider: Some(Arc::from("openai")),
                    arrived_ms: 1_700_000_000_123,
                    status: 200,
                    total_us: 9_876,
                    attempts: 1,
                    body_bytes: 512,
                    classes: vec![("input_tokens".into(), 100), ("output_tokens".into(), 250)],
                    ..Unit::default()
                },
                fee_count: 2,
                ..Sealed::default()
            };
            let (seq, hash) = chain
                .link_unit(&sealed, ledger.node, 1_700_000_000_200)
                .expect("access line queued");
            let line = chain.line(seq).expect("access line held");
            expected.push((seq, hash, line.rendered_text()));
        }
        assert!(chain.group().len() >= 3 * 256, "several full segments fit");
        assert!(
            chain
                .pending
                .iter()
                .take(512)
                .map(|(_, _, body)| body.len())
                .sum::<usize>()
                > 256 << 10,
            "the cross-segment read must exceed the former answer ceiling"
        );
    }
    let journal = ledger.wal.get().expect("a journal");
    assert_eq!(journal.store().store().commit_out(), 1 << 20);
    let before = lock(&held).generation;
    assert!(crate::journal::fixture::run(ledger.flush()));
    assert_eq!(journal.sequence(), 1_024);
    assert!(
        lock(&held).generation - before <= 4,
        "whole segments commit together"
    );

    let page = crate::journal::fixture::run(journal.frames_at(225, 64))
        .expect("two whole segments fit the answer");
    assert_eq!(page.len(), 64);
    for (frame, (seq, hash, text)) in page.iter().zip(&expected[224..288]) {
        let line = line_from_body(&frame.body, frame.node_seq).expect("actual access body decodes");
        assert_eq!((line.seq, line.hash), (*seq, *hash));
        assert_eq!(line.rendered_text().as_ref(), text.as_ref());
    }
    let all = crate::journal::fixture::run(journal.frames()).expect("all committed frames verify");
    assert_eq!(all.len(), expected.len());
    for (frame, (seq, hash, _)) in all.iter().zip(expected) {
        let line = line_from_body(&frame.body, frame.node_seq).expect("access body decodes");
        assert_eq!((line.seq, line.hash), (seq, hash));
    }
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
            instance: if idx == 0 { ADMIN.into() } else { "llm".into() },
            key: key.map(str::to_owned),
            group: group.map(str::to_owned),
            named: named.map(Arc::from),
            member: member.map(Arc::from),
            provider: provider.map(Arc::from),
            status,
            attempts,
            total_us: 420 + seq,
            body_bytes,
            end,
            ..Unit::default()
        };
        if idx % 2 == 1 {
            unit.classes.push(("input_tokens".into(), 12_500_000));
            unit.classes.push(("output_tokens".into(), 3_000_000));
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

        assert_eq!(
            unit_bytes(&sealed.unit),
            HEADER + ref_frame.len(),
            "case {idx}: queued byte accounting"
        );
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
    // Expired minute/day windows are pruned while active windows and lifetime 0 survive.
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

    // `audit_keys_page` returns `next_cursor` and honors the `after` filter.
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

#[test]
fn link_unit_constant_blocks_recompute_identically() {
    // Golden hashes and body digests captured from pre-B5 `Chain::link_unit` at `77651986b96`.
    const GOLDEN_HASH1: [u8; 32] = [
        0xc6, 0xde, 0xa5, 0x3d, 0x36, 0xb6, 0x83, 0x94, 0x7c, 0x85, 0x96, 0x03, 0xd2, 0x69, 0x1d,
        0x2a, 0x22, 0xb6, 0x0e, 0xee, 0x9c, 0xf7, 0xf8, 0x6a, 0xfe, 0x48, 0x75, 0x6a, 0xd6, 0x08,
        0xcf, 0xf8,
    ];
    const GOLDEN_BODY1_SHA256: [u8; 32] = [
        0x6c, 0xc4, 0xc2, 0x4b, 0xb8, 0x62, 0xc8, 0xd5, 0xd6, 0x89, 0xe3, 0x25, 0x42, 0x8e, 0x8c,
        0x21, 0x2a, 0x7f, 0x1f, 0x8b, 0x3a, 0x23, 0x07, 0x3e, 0xc0, 0x7e, 0x89, 0x30, 0x6d, 0x9a,
        0x65, 0x51,
    ];
    const GOLDEN_HASH2: [u8; 32] = [
        0x58, 0xfa, 0xed, 0xa9, 0x73, 0x7c, 0x0b, 0xd7, 0xb5, 0x46, 0x5a, 0x81, 0xe8, 0x0a, 0xff,
        0x2d, 0x77, 0x1c, 0xda, 0x15, 0x2b, 0x1a, 0xb9, 0x55, 0xa9, 0xb6, 0xa6, 0x99, 0xd2, 0x04,
        0x1d, 0xc3,
    ];
    const GOLDEN_BODY2_SHA256: [u8; 32] = [
        0x57, 0x6c, 0x98, 0x88, 0xbe, 0x55, 0xee, 0x69, 0x3b, 0x70, 0x7c, 0x4f, 0xb6, 0xd7, 0x05,
        0xfb, 0x0f, 0x55, 0xf9, 0x6a, 0xb0, 0xd7, 0xd1, 0x56, 0xc0, 0x3e, 0xdd, 0x0b, 0x19, 0xfe,
        0x15, 0xe9,
    ];

    let mut chain = Chain::default();
    let full = Sealed {
        unit: Unit {
            request_id: 42,
            instance: std::borrow::Cow::Borrowed("models"),
            key: Some("vk_test".to_owned()),
            group: Some("eng".to_owned()),
            named: Some(Arc::from("chat")),
            member: Some(Arc::from("gpt-4")),
            provider: Some(Arc::from("openai")),
            arrived_ms: 1_700_000_000_123,
            status: 200,
            total_us: 9_876,
            attempts: 1,
            body_bytes: 512,
            classes: vec![
                (std::borrow::Cow::Borrowed("input_tokens"), 100),
                (std::borrow::Cow::Borrowed("output_tokens"), 250),
            ],
            ..Unit::default()
        },
        fee_count: 2,
        ..Sealed::default()
    };
    let (seq1, hash1) = chain
        .link_unit(&full, 7, 1_700_000_000_200)
        .expect("full unit linked");
    let line1 = chain.line(seq1).expect("line 1 held");
    assert_eq!(line1.hash, hash1);
    assert_eq!(hash1, GOLDEN_HASH1);
    assert_eq!(line1.body.len(), 645);
    assert_eq!(busbar_crypto::sha256(&line1.body), GOLDEN_BODY1_SHA256);
    assert!(recomputes(&line1.body, line1.at));
    let parsed1 = line_from_body(&line1.body, line1.at).expect("line 1 parses");
    assert_eq!(
        (parsed1.seq, parsed1.hash, parsed1.prev_hash),
        (seq1, hash1, [0; 32])
    );
    assert!(parsed1.rendered_text().contains("\"unit_key\":\"42\""));

    let bare = Sealed {
        unit: Unit {
            request_id: 43,
            instance: std::borrow::Cow::Borrowed("models"),
            arrived_ms: 1_700_000_001_000,
            end: End::Refused("denied"),
            ..Unit::default()
        },
        ..Sealed::default()
    };
    let (seq2, hash2) = chain
        .link_unit(&bare, 7, 1_700_000_001_050)
        .expect("bare unit linked");
    let line2 = chain.line(seq2).expect("line 2 held");
    assert_eq!(hash2, GOLDEN_HASH2);
    assert_eq!(line2.body.len(), 563);
    assert_eq!(busbar_crypto::sha256(&line2.body), GOLDEN_BODY2_SHA256);
    assert!(recomputes(&line2.body, line2.at));
    let parsed2 = line_from_body(&line2.body, line2.at).expect("line 2 parses");
    assert_eq!(
        (parsed2.seq, parsed2.hash, parsed2.prev_hash),
        (seq2, hash2, hash1)
    );
}

/// When the first of a test's refused requests arrived; each next one arrives a millisecond later.
const REFUSED_FROM: u64 = 1_700_000_000_000;

/// A client's retry: refused while the audit journal is at capacity, it leaves the way every request does.
fn retry(ledger: &Ledger, refused: &std::sync::atomic::AtomicU64) {
    if ledger.admit(None, false).is_err_and(|over| over.stalled) {
        ledger.seal(Unit {
            arrived_ms: REFUSED_FROM + refused.fetch_add(1, Ordering::AcqRel),
            instance: "llm".into(),
            status: 503,
            end: End::Refused("durability_unavailable"),
            ..Unit::default()
        });
    }
}

#[test]
fn a_full_journal_reopens_while_refused_clients_keep_retrying() {
    let (ledger, held) = kept("gate-reopens");
    ledger.set_notary_live_for_test(true);
    // The journal is filled to its gate: one served request over seven eighths of its bound.
    for _ in 0..HELD_MOST.0 / 8 * 7 {
        assert!(ledger.state().chain.stage(run_of(&[0])).is_some());
    }
    ledger.seal(Unit {
        status: 200,
        ..Unit::default()
    });
    ledger.flush_intake();
    assert!(
        ledger.admit(None, false).is_err_and(|over| over.stalled),
        "the gate shuts"
    );
    // Every client retries at once, then faster than each commit drains.
    let refused = Arc::new(std::sync::atomic::AtomicU64::new(0));
    for _ in 0..HELD_MOST.0 / 8 {
        retry(&ledger, &refused);
    }
    let (clients, count) = (Arc::clone(&ledger), Arc::clone(&refused));
    lock(&held).on_commit = Some(Box::new(move |_| {
        for _ in 0..256 {
            retry(&clients, &count);
        }
        None
    }));
    assert!(crate::journal::fixture::run(ledger.flush()));
    ledger.flush_intake();
    assert!(
        ledger.admit(None, false).is_ok(),
        "refused requests hold the gate shut"
    );
    assert!(crate::journal::fixture::run(ledger.flush()));
    lock(&held).on_commit = None;

    // One chained row stands for them all, after the served request's.
    let sent = refused.load(Ordering::Acquire);
    assert!(sent >= 8_192);
    let journal = ledger.wal.get().expect("a journal");
    let last = |journal: &Journal| {
        let frames = crate::journal::fixture::run(journal.frames_at(journal.sequence(), 1));
        let frame = frames.expect("frames").pop().expect("the last frame");
        line_from_body(&frame.body, frame.node_seq).expect("an audit line")
    };
    let row = last(journal);
    assert_eq!(row.seq, 2, "one row, not one for each refusal");
    let served = ledger.state().chain.line(1).map(|line| line.hash);
    assert_eq!(Some(row.prev_hash), served);
    let text = row.rendered_text();
    for told in [
        format!(r#""class":"durability_unavailable","quantity":"{sent}""#),
        format!(r#""wall_ms":"{REFUSED_FROM}""#),
        format!(r#""total_us":"{}""#, (sent - 1) * 1_000),
        r#""status":"503""#.to_owned(),
    ] {
        assert!(text.contains(&told), "{told} is not in {text}");
    }

    // Work already sent upstream keeps a row of its own when its billing is refused.
    ledger.seal(Unit {
        status: 503,
        attempts: 1,
        end: End::Refused("durability_unavailable"),
        ..Unit::default()
    });
    ledger.flush_intake();
    assert!(crate::journal::fixture::run(ledger.flush()));
    let own = last(journal).rendered_text();
    assert!(own.contains(r#""attempts_total":"1""#), "{own}");
    assert!(!own.contains("durability_unavailable"), "{own}");
}

#[test]
fn request_threads_only_queue_and_a_full_queue_refuses() {
    let (ledger, _held) = kept("queue-only");
    ledger.set_notary_live_for_test(true);
    let mut queued = 0;
    while ledger.admit(None, false).is_ok() {
        ledger.seal(Unit {
            status: 200,
            ..Unit::default()
        });
        queued += 1;
        assert_eq!(
            ledger.state().chain.seq,
            0,
            "a request thread linked the queue at {queued}"
        );
        assert!(queued < HELD_MOST.0, "the queue has no bound");
    }
    ledger.flush_intake();
    assert_eq!(ledger.state().chain.seq, queued as u64, "none is dropped");
    assert!(crate::journal::fixture::run(ledger.flush()));
    assert!(ledger.admit(None, false).is_ok(), "the commit makes room");
}

#[test]
fn drain_snapshot_counts_taken_frames_until_the_commit_returns() {
    let (ledger, held) = kept("drain-observation");
    link(&ledger);
    let (arrived, go) = lock(&held).hold();
    let ended = flushing(&ledger);
    arrived.recv_timeout(SOON).expect("commit is blocked");
    let before = ledger.audit_drain();
    go.send(()).expect("release the commit");
    ended.recv_timeout(SOON).expect("commit finished");
    let after = ledger.audit_drain();
    assert!(before.contains(r#""durable":true,"committed":0,"staged":1,"#));
    assert!(before.contains(r#""pending":1,"#));
    assert!(!before.contains(r#""pending_bytes":0,"#));
    assert!(after.contains(r#""committed":1,"staged":1,"#));
    assert!(after.contains(r#""pending":0,"pending_bytes":0,"#));
    assert!(after.contains(r#""batches":1,"committed_requests":0,"commit_errors":0,"dropped":0}"#));
    assert_eq!(
        ledger.audit_drain(),
        after,
        "reading must not stamp or flush"
    );
}

#[test]
fn active_admissions_reserve_journal_frames_until_their_holds_end() {
    let (ledger, _held) = kept("active-journal-reservations");
    ledger.set_notary_live_for_test(true);
    let mut holds = Vec::new();
    for _ in 0..HELD_MOST.0 {
        match ledger.admit(None, false) {
            Ok(hold) => holds.push(hold),
            Err(over) => {
                assert!(over.stalled);
                break;
            }
        }
    }
    assert!(
        holds.len() < HELD_MOST.0,
        "active requests bypass journal admission"
    );
    assert!(ledger.admit(None, false).is_err());
    holds.pop();
    assert!(
        ledger.admit(None, false).is_ok(),
        "abandoned admission releases its frame"
    );
    let owned = holds
        .pop()
        .expect("an admission")
        .into_owned(Arc::clone(&ledger));
    let replacement = ledger.admit(None, false).expect("the other released frame");
    assert!(
        ledger.admit(None, false).is_err(),
        "owned hold keeps its frame"
    );
    drop(owned);
    assert!(ledger.admit(None, false).is_ok());
    drop(replacement);
}

#[test]
fn queued_journal_bytes_close_admission_before_served_evidence_is_lost() {
    let (ledger, _held) = kept("queued-journal-bytes");
    ledger.set_notary_live_for_test(true);
    let mut accepted = 0;
    for _ in 0..256 {
        let Ok(hold) = ledger.admit(None, false) else {
            break;
        };
        ledger.seal(Unit {
            key: Some("k".repeat(256 * 1024)),
            status: 200,
            ..Unit::default()
        });
        drop(hold);
        accepted += 1;
    }
    assert!(accepted < 256, "queued bytes are invisible to admission");
    assert!(ledger.admit(None, false).is_err());
    ledger.flush_intake();
    assert_eq!(
        ledger.state().chain.seq,
        accepted,
        "all accepted evidence survives sealing"
    );
    assert!(crate::journal::fixture::run(ledger.flush()));
    assert!(
        ledger.admit(None, false).is_ok(),
        "persistence releases bytes"
    );
}

#[test]
fn queued_byte_accounting_matches_fractional_and_large_usage_quantities() {
    for micros in [0, 1, 10, 100_001, 1_000_000, 1_000_010, u64::MAX] {
        let mut chain = Chain::default();
        let sealed = Sealed {
            unit: Unit {
                classes: vec![("usage".into(), micros)],
                ..Unit::default()
            },
            ..Sealed::default()
        };
        chain.link_unit(&sealed, 7, 1_000);
        let body = &chain.pending.back().expect("line").2;
        assert_eq!(unit_bytes(&sealed.unit), HEADER + body.len(), "{micros}");
    }
}

fn successful_request(ledger: &Ledger, attempts: u32) {
    ledger.seal(Unit {
        instance: "llm".into(),
        status: 200,
        attempts,
        ..Unit::default()
    });
}

fn assert_committed_requests(ledger: &Ledger, count: u64) {
    let snapshot = ledger.audit_drain();
    assert!(
        snapshot.contains(&format!("\"committed_requests\":{count},")),
        "{snapshot}"
    );
}

#[test]
fn committed_requests_exclude_controls_unsuccessful_and_admin_units() {
    let (ledger, _) = kept("committed-request-kinds");
    let deployment = super::super::keyset::ephemeral().expect("deployment key");
    let notary = DelegatedSigner::generate().expect("notary key");
    approve_signer(&deployment).expect("approve deployment");
    approve_signer(&notary).expect("approve notary");
    {
        let mut state = ledger.state();
        let (_, line) = state
            .chain
            .link_cert(&deployment, &notary, ledger.node, 1_000)
            .expect("certificate");
        state.chain.push(line);
    }
    successful_request(&ledger, 3); // Three upstream attempts still make one request unit.
    ledger.seal(Unit {
        instance: "llm".into(),
        status: 204,
        ..Unit::default()
    });
    for (instance, status, end) in [
        ("llm", 503, End::Completed),
        ("llm", 302, End::Completed),
        ("llm", 0, End::Completed),
        ("llm", 200, End::Failed),
        ("llm", 200, End::CallerGone),
        ("llm", 200, End::Refused("limit")),
        (super::super::ADMIN, 200, End::Completed),
    ] {
        ledger.seal(Unit {
            instance: instance.into(),
            status,
            end,
            ..Unit::default()
        });
    }
    {
        let mut state = ledger.state();
        state.chain.journal(Arc::from([1u8]), 0, PendingHead::None);
        state.chain.stage(run_of(&[8])).expect("control staged");
        state
            .chain
            .stage(vec![(Class::Transaction, 0, vec![0; 8])])
            .expect("raw control staged");
    }
    assert_committed_requests(&ledger, 0);
    assert!(crate::journal::fixture::run(ledger.flush()));
    assert_committed_requests(&ledger, 2);
    assert!(crate::journal::fixture::run(ledger.flush()));
    assert_committed_requests(&ledger, 2);
}

#[test]
fn committed_requests_wait_for_acknowledgment_and_count_retries_once() {
    let (ledger, held) = kept("committed-request-retry");
    successful_request(&ledger, 1);
    // The store applies the frame but loses every reply; no acknowledgment yet.
    lock(&held).lose = 3;
    assert!(!crate::journal::fixture::run(ledger.flush()));
    assert_committed_requests(&ledger, 0);
    successful_request(&ledger, 1);
    // Readback acknowledges the first frame; the next tip read fails.
    lock(&held).reads.extend([false, true]);
    assert!(!crate::journal::fixture::run(ledger.flush()));
    assert_committed_requests(&ledger, 1);
    assert!(crate::journal::fixture::run(ledger.flush()));
    assert_committed_requests(&ledger, 2);
    assert!(crate::journal::fixture::run(ledger.flush()));
    assert_committed_requests(&ledger, 2);
}

#[test]
fn committed_requests_keep_metadata_when_taken_batch_is_returned() {
    let (ledger, _) = kept("committed-request-return");
    successful_request(&ledger, 1);
    {
        let taken = Taken::new(&ledger);
        assert_eq!(taken.rows.pending.len(), 1);
        assert_committed_requests(&ledger, 0);
        successful_request(&ledger, 1);
        // Dropping an unfinished driver returns its frames before later arrivals.
    }
    assert_committed_requests(&ledger, 0);
    assert!(crate::journal::fixture::run(ledger.flush()));
    assert_committed_requests(&ledger, 2);
}

fn bind_test_notary(ledger: &Ledger) {
    let deployment = super::super::keyset::ephemeral().expect("deployment key");
    let notary = DelegatedSigner::generate().expect("notary key");
    approve_signer(&deployment).expect("approve deployment");
    approve_signer(&notary).expect("approve notary");
    let cert = {
        let mut state = ledger.state();
        let (cert, line) = state
            .chain
            .link_cert(&deployment, &notary, ledger.node, 1_000)
            .expect("cert");
        state.chain.push(line);
        cert
    };
    let keys = Notary {
        deployment,
        notary,
        cert,
        every_ms: 100,
        host: "test-host".to_owned(),
        registry: None,
    };
    assert!(ledger.notary.set(keys).is_ok());
}

#[test]
fn durable_chain_retains_spans_past_lines_max_and_anchors_early_range() {
    let (ledger, _held) = kept("p0-3-durable-spans");
    bind_test_notary(&ledger);
    for _ in 0..(LINES_MAX + 10) {
        link(&ledger);
        ledger.stamp();
    }
    assert!(
        ledger.state().chain.spans.len() >= LINES_MAX + 10,
        "durable chain must not evict spans at LINES_MAX"
    );
    let page = crate::journal::fixture::run(ledger.audit_range("from=1&to=2")).expect("range");
    assert!(page.contains(r#""complete":true"#), "{page}");
    assert!(page.contains(r#""incomplete":false"#), "{page}");
    assert!(!page.contains(r#""anchor":null"#), "{page}");
}

#[test]
fn audit_range_fetches_cover_from_durable_journal_and_rejects_unanchored_future_stamp() {
    let (ledger, _held) = kept("p0-3-cover-journal");
    bind_test_notary(&ledger);
    // Lines 2..=5 stamped in one page (line 1 is the cert).
    for _ in 0..4 {
        link(&ledger);
    }
    ledger.stamp();
    // Push enough lines to evict lines 1..=5 from the RAM ring.
    for _ in 0..(RING + 5) {
        link(&ledger);
    }
    ledger.stamp();
    assert!(crate::journal::fixture::run(ledger.flush()));
    let page = crate::journal::fixture::run(ledger.audit_range("from=1&to=2")).expect("range");
    assert!(
        !page.contains(r#""cover":[]"#),
        "missing cover lines 3..=5 must be fetched from durable journal: {page}"
    );
    assert!(page.contains(r#""complete":true"#), "{page}");
    assert!(!page.contains(r#""anchor":null"#), "{page}");

    // If a future stamp starts past `last` without retrievable cover continuity, it must not anchor.
    {
        let mut state = ledger.state();
        state.chain.spans.retain(|&(_, from, _)| from > 2);
        state.chain.stamps.retain(|s| s.from > 2);
        // Simulate a non-retrievable gap by making the remaining future stamp start beyond RING from 2.
        state.chain.spans.retain(|&(_, _, to)| to > 2 + RING);
        state.chain.stamps.retain(|s| s.to > 2 + RING);
    }
    let unanchored =
        crate::journal::fixture::run(ledger.audit_range("from=1&to=2")).expect("range");
    assert!(
        unanchored.contains(r#""anchor":null"#),
        "future stamp without uninterrupted cover continuity must not anchor: {unanchored}"
    );
    assert!(unanchored.contains(r#""incomplete":true"#), "{unanchored}");
    assert!(unanchored.contains(r#""complete":false"#), "{unanchored}");
}

/// A durable ledger whose journal has no room, holding one ended metered unit it could not link.
fn unit_held_back(id: &str) -> (Arc<Ledger>, crate::journal::fixture::Held) {
    let (ledger, held) = kept(id);
    ledger.set_notary_live_for_test(true);
    {
        let chunk: Arc<[u8]> = Arc::from(vec![0u8; 32 * 1024]);
        let mut state = ledger.state();
        while !state.chain.full(1, chunk.len() + HEADER) {
            assert_ne!(
                state
                    .chain
                    .journal(Arc::clone(&chunk), 0, PendingHead::None),
                0
            );
        }
        let rem = HELD_MOST
            .1
            .saturating_sub(
                state
                    .chain
                    .taken
                    .1
                    .saturating_add(state.chain.pending_bytes),
            )
            .saturating_sub(HEADER);
        if rem > 0 {
            assert_ne!(
                state
                    .chain
                    .journal(Arc::from(vec![0u8; rem]), 0, PendingHead::None),
                0
            );
        }
        ledger.note_room(&state.chain);
    }
    ledger.seal(Unit {
        instance: "llm".into(),
        key: Some("vk_metered".into()),
        money: true,
        status: 200,
        classes: vec![("input".into(), 1_000_000)],
        ..Unit::default()
    });
    ledger.flush_intake();
    (ledger, held)
}

#[test]
fn metered_unit_retained_at_durable_journal_ceiling_and_metered_once() {
    let (ledger, _held) = unit_held_back("p1-1-metered-ceiling");
    {
        let state = ledger.state();
        assert_eq!(state.chain.dropped, 0, "metered unit must not be dropped");
        assert_eq!(state.chain.seq, 0, "journal is full so not linked yet");
        assert!(
            state.live_meter.is_empty(),
            "metered unit must not be billed before its audit link succeeds"
        );
    }
    assert_eq!(ledger.intake_len.load(Ordering::Acquire), 1);

    // Free journal capacity and retry intake.
    assert!(crate::journal::fixture::run(ledger.flush()));
    ledger.flush_intake();
    assert_eq!(ledger.intake_len.load(Ordering::Acquire), 0);
    {
        let state = ledger.state();
        assert_eq!(state.chain.seq, 1, "retained metered unit is now linked");
        let total: u128 = state
            .live_meter
            .iter()
            .filter(|(c, _)| {
                matches!(&c.counter, crate::audit::money::Counter::Unit(u) if u == "input")
            })
            .map(|(_, v)| *v)
            .sum();
        assert_eq!(total, 1_000_000, "metered exactly once");
    }
    // A second flush_intake must not double-meter.
    ledger.flush_intake();
    let total: u128 = ledger
        .state()
        .live_meter
        .iter()
        .filter(
            |(c, _)| matches!(&c.counter, crate::audit::money::Counter::Unit(u) if u == "input"),
        )
        .map(|(_, v)| *v)
        .sum();
    assert_eq!(total, 1_000_000, "retry must not double-meter");
}

#[test]
fn plane_rows_drained_is_side_effect_free_and_drain_journal_checks_refusals() {
    let (ledger, _held) = kept("p1-2-shutdown-ready");
    ledger.set_notary_live_for_test(true);
    ledger.seal(Unit {
        instance: "llm".into(),
        status: 200,
        ..Unit::default()
    });
    assert!(ledger.plane_rows_drained());
    assert_eq!(
        ledger.intake_len.load(Ordering::Acquire),
        1,
        "plane_rows_drained must be side-effect-free and not flush intake"
    );
    // Outstanding deferred durability refusals and pending journal frames must fail drain_journal.
    {
        let filler: Arc<[u8]> = Arc::from([]);
        let mut state = ledger.state();
        let full = (0..HELD_MOST.0).map(|_| (Class::Transaction, 0, Arc::clone(&filler)));
        state.chain.pending.extend(full);
        state.chain.pending_bytes = bytes_of(&state.chain.pending);
        ledger.note_room(&state.chain);
    }
    ledger.seal(Unit {
        instance: "llm".into(),
        status: 503,
        end: End::Refused("durability_unavailable"),
        ..Unit::default()
    });
    assert!(
        ledger.drain_journal().is_err(),
        "drain_journal must fail when refusals or journal frames remain unpersisted"
    );
    // The counted refusal alone, with no unit and no frame left, is enough.
    {
        let mut state = ledger.state();
        state.chain.pending.clear();
        state.chain.pending_heads.clear();
        state.chain.pending_bytes = 0;
    }
    lock(&ledger.intake_drain).retry.clear();
    ledger.intake_len.store(0, Ordering::Release);
    assert_ne!(ledger.refused.load(Ordering::Acquire), 0);
    assert!(
        !ledger.shutdown_drained(),
        "a counted refusal without its row is not drained"
    );
}

#[test]
fn rowless_dropped_refusals_are_counted_in_audit_drain_dropped() {
    let (ledger, _held) = kept("p2-5-rowless-dropped");
    ledger.set_notary_live_for_test(true);
    {
        let filler: Arc<[u8]> = Arc::from([]);
        let mut state = ledger.state();
        let full = (0..HELD_MOST.0).map(|_| (Class::Transaction, 0, Arc::clone(&filler)));
        state.chain.pending.extend(full);
        state.chain.pending_bytes = bytes_of(&state.chain.pending);
        ledger.note_room(&state.chain);
    }
    ledger.seal(Unit {
        instance: "llm".into(),
        status: 429,
        end: End::Refused("rate_limited"),
        ..Unit::default()
    });
    let drain = ledger.audit_drain();
    assert!(
        drain.contains(r#""dropped":1}"#),
        "rowless refusal drop must be reflected in audit_drain.dropped: {drain}"
    );
}

#[test]
fn direct_component_framing_matches_reference_for_decimal_and_attribution_edges() {
    let mut chain = Chain::default();
    let node = 0xfeed_face_cafe_beefu64;
    let micros_cases: &[u64] = &[
        0,
        1,
        10,
        100,
        250,
        1_000_000,
        1_500_000,
        123_456_789,
        u64::MAX,
    ];
    let attr_cases = [
        (None, None, None, None, 0u32, End::Completed),
        (Some("g"), None, None, Some("m"), 1, End::Completed),
        (None, Some("set"), Some("prov"), None, 0, End::Completed),
        (
            Some("team"),
            Some("pool"),
            Some("openai"),
            Some("gpt-4o"),
            2,
            End::Failed,
        ),
    ];
    for (idx, (&micros, &(group, named, provider, member, attempts, end))) in micros_cases
        .iter()
        .zip(attr_cases.iter().cycle())
        .enumerate()
    {
        let seq = (idx as u64) + 1;
        let prev = chain.head;
        let linked_ms = 1_700_000_000_000 + seq * 1_000;
        let sealed = Sealed {
            seq,
            unit: Unit {
                request_id: 500 + seq,
                arrived_ms: linked_ms - 5,
                instance: "models".into(),
                key: (idx % 2 == 0).then(|| "vk_direct".to_owned()),
                group: group.map(str::to_owned),
                named: named.map(Arc::from),
                member: member.map(Arc::from),
                provider: provider.map(Arc::from),
                status: 200,
                attempts,
                total_us: 333,
                body_bytes: 64,
                end,
                classes: vec![("input_tokens".into(), micros)],
                ..Unit::default()
            },
            fee_count: 1,
            ..Sealed::default()
        };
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

        assert_eq!(unit_bytes(&sealed.unit), HEADER + ref_frame.len());
        let (got_seq, got_hash) = chain
            .link_unit(&sealed, node, linked_ms)
            .expect("unit linked");
        let got = chain.line(got_seq).expect("line held");
        assert_eq!(got_hash, ref_line.hash, "micros={micros}: v1 hash mismatch");
        assert_eq!(
            got.body.as_ref(),
            ref_frame.as_slice(),
            "micros={micros}: v1 frame bytes mismatch"
        );
        assert!(recomputes(&got.body, got.at));
    }
}

#[test]
fn a_minted_keys_line_names_its_issuer_and_client() {
    let mut chain = Chain::default();
    let node = 7;
    let sealed = Sealed {
        seq: 1,
        unit: Unit {
            key: Some("vk_1".into()),
            minted_via: Some(("oauth_as".into(), "client-1".into())),
            status: 200,
            end: End::Completed,
            ..Unit::default()
        },
        ..Sealed::default()
    };
    let content = unit_content(&sealed, node);
    let (framer, wall) = publish(&content, false).expect("reference publish");
    let reference = framer.link(1_000, 1, &[0; 32], wall);
    let mut header = Writer::default();
    header.text(body::LINK_TAG);
    header.text(LINK_V1);
    header.num(1);
    header.bytes(&[0; 32]);
    header.bytes(&reference.hash);
    header.num(1_000);
    let mut frame = header.finish();
    frame.extend_from_slice(&content);

    chain.link_unit(&sealed, node, 1_000);
    let got = chain.lines.back().expect("linked line");
    assert_eq!(got.hash, reference.hash);
    assert_eq!(got.body.as_ref(), frame.as_slice());
    assert_eq!(unit_bytes(&sealed.unit), HEADER + got.body.len());
    assert!(recomputes(&got.body, got.at));
    let text = got.rendered_text();
    assert!(
        text.contains(r#""minted_via_issuer":"oauth_as","minted_via_client":"client-1""#),
        "{text}"
    );
}

#[test]
fn a_full_ring_over_a_journal_reports_no_missing_lines() {
    let (ledger, _held) = kept("verify-full-ring");
    bind_test_notary(&ledger);
    for _ in 0..(RING + 5) {
        link(&ledger);
    }
    ledger.stamp();
    let mut findings = Vec::new();
    ledger.verify_chain(&mut findings);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn a_short_ring_missing_its_first_line_is_reported() {
    let (ledger, _held) = kept("verify-short-ring");
    bind_test_notary(&ledger);
    for _ in 0..4 {
        link(&ledger);
    }
    ledger.stamp();
    ledger.state().chain.lines.pop_front();
    let mut findings = Vec::new();
    ledger.verify_chain(&mut findings);
    assert!(
        findings.iter().any(|f| f.contains("are missing above")),
        "{findings:?}"
    );
}

#[test]
fn a_journaled_chain_bounds_the_page_positions_it_keeps() {
    let (ledger, _held) = kept("spans-bounded");
    bind_test_notary(&ledger);
    // All zero, so the allocator hands out untouched pages and the size costs no memory.
    ledger.state().chain.spans = vec![(0, 0, 0); LINES_MAX << 12].into();
    link(&ledger);
    ledger.stamp();
    let state = ledger.state();
    assert_eq!(state.chain.spans.len(), LINES_MAX << 12);
    assert_eq!(
        state.chain.spans.back().map(|span| span.2),
        Some(state.chain.seq)
    );
}

#[test]
fn an_unlinked_metered_unit_counts_as_pending_money() {
    let (ledger, _held) = unit_held_back("unlinked-money");
    assert_eq!(ledger.intake_len.load(Ordering::Acquire), 1);
    assert!(ledger.state().pending.is_empty());
    assert!(
        ledger.has_pending_money(),
        "the money writer must wait for a unit that is not linked yet"
    );
}

#[test]
fn a_commit_that_cannot_link_the_backlog_does_not_wake_itself() {
    let (ledger, _held) = unit_held_back("flush-no-self-wake");
    crate::journal::fixture::run(async {
        let _driver = ledger.wal.get().expect("journal").driver().await;
        ledger.notify_intake();
        let flushed = carriers::within(Duration::from_millis(40), ledger.flush_sealing()).await;
        assert!(flushed.is_none(), "the commit waits for the driver");
    });
    assert!(
        !ledger.intake_woken.load(Ordering::Acquire),
        "a pass that linked nothing must not wake the next one"
    );
}

/// The key id of the deployment keyset a boot over `store` binds under the signing key `current`.
fn deployed(
    store: &crate::store::CoreStore,
    current: [u8; 32],
    earlier: &[[u8; 32]],
) -> Result<Box<str>, String> {
    let signer = crate::tokens::Signer::of_secrets(&current, earlier)?;
    let keys = crate::authn::Keys::signed_by(Some(signer));
    let bound = super::super::keyset::deployment(store, Some(&current), &keys);
    crate::journal::fixture::run(bound).map(|key| key.public_key().key_id.clone())
}

#[test]
fn a_rotated_signing_key_opens_the_deployment_keyset_and_seals_it_again() {
    let store = crate::journal::fixture::lasting_store("keyset-rotation");
    let (old, new) = ([1; 32], [2; 32]);
    let minted = deployed(&store, old, &[]).expect("the keyset is minted");
    let why = deployed(&store, new, &[]).expect_err("the old key is not named");
    assert!(why.contains("auth.signing_keys_verify_only"), "{why}");
    assert_eq!(deployed(&store, new, &[old]), Ok(minted.clone()));
    // Sealed under the new key now, so the old one can go.
    assert_eq!(deployed(&store, new, &[]), Ok(minted));
    assert!(deployed(&store, old, &[]).is_err());
}

#[test]
fn a_read_without_totals_keeps_those_held_and_replaces_the_windows() {
    use super::super::money::{Counter, Row, Tick, Use, Writer};
    use std::collections::BTreeMap;

    let used = |window| Use {
        bucket: "k".to_owned(),
        window,
        lane: String::new(),
        counter: Counter::Requests,
        era: String::new(),
    };
    let held = |window, n| {
        let total = BTreeMap::from([(used(0), 3)]);
        let cells = BTreeMap::from([(used(window), n)]);
        let windows = BTreeMap::from([(0, total), (window, cells)]);
        BTreeMap::from([("k".to_owned(), windows)])
    };
    let (store, _held) = crate::journal::fixture::store("cold-read-no-totals");
    let ledger = Ledger::new(Vec::new(), Vec::new());
    ledger.state().pinned_windows.insert(172_800, 1);
    ledger.state().budgets = held(86_400, 5);
    crate::journal::fixture::run(async {
        let mut writer = Writer::open(&store, 7).await.expect("a sibling's writer");
        let owed = BTreeMap::from([(Row::Use(used(0)), 9), (Row::Use(used(172_800)), 4)]);
        assert_eq!(writer.tick(|| owed).await, Tick::Committed);
        assert_eq!(ledger.cold_read(&store, false).await, Ok(()));
    });
    assert_eq!(ledger.state().budgets, held(172_800, 4));
}

#[test]
fn a_range_the_journal_cannot_be_read_for_is_refused_and_can_be_retried() {
    let (ledger, held) = kept("range-read-fails");
    for _ in 0..(RING + 5) {
        link(&ledger);
    }
    assert!(crate::journal::fixture::run(ledger.flush()));
    lock(&held).reads.push_back(true);
    let refused = crate::journal::fixture::run(ledger.audit_range("from=1&to=2"))
        .expect_err("an unreadable journal is not a gap in the audit");
    assert_eq!(refused.0, "store_unavailable");
    let page = crate::journal::fixture::run(ledger.audit_range("from=1&to=2")).expect("range");
    assert!(page.contains(r#""gaps":[]"#), "{page}");
    assert!(page.contains(r#""returned_from":"1""#), "{page}");
    assert!(page.contains(r#""returned_to":"2""#), "{page}");
}

#[test]
fn a_range_ends_at_the_newest_line_the_journal_holds() {
    use busbar_plugin_sdk::fail::{refused, Fail};

    let (ledger, held) = kept("range-uncommitted");
    link(&ledger);
    link(&ledger);
    assert!(crate::journal::fixture::run(ledger.flush()));
    link(&ledger);
    lock(&held).on_commit = Some(Box::new(|_| {
        Some(Err(Fail::refused_because(refused::R_DENIED, "read-only")))
    }));
    let page = crate::journal::fixture::run(ledger.audit_range("from=1&to=3")).expect("range");
    assert!(page.contains(r#""snapshot_to":"2""#), "{page}");
    assert!(page.contains(r#""returned_to":"2""#), "{page}");
    let gaps = r#""gaps":[{"from":"3","to":"3"}]"#;
    assert!(page.contains(gaps), "{page}");
}

#[test]
fn a_range_whose_stamps_cannot_be_read_is_refused_and_can_be_retried() {
    let (ledger, held) = kept("range-stamps-unread");
    bind_test_notary(&ledger);
    for _ in 0..(LINES_MAX + 10) {
        link(&ledger);
        ledger.stamp();
    }
    assert!(crate::journal::fixture::run(ledger.flush()));
    let range = || crate::journal::fixture::run(ledger.audit_range("from=1&to=2"));
    let good = range().expect("range");
    // The lines are read, and the stamp above them is not.
    lock(&held).reads.extend([false, true]);
    let refused = range().map_err(|(code, _)| code);
    assert_eq!(refused, Err("store_unavailable"));
    assert_eq!(range(), Ok(good));
}

#[test]
fn a_range_near_the_end_of_a_long_journal_answers_in_its_first_page() {
    let (ledger, _held) = kept("range-first-page");
    bind_test_notary(&ledger);
    for _ in 0..(RING + 300) {
        link(&ledger);
        ledger.stamp();
    }
    assert!(crate::journal::fixture::run(ledger.flush()));
    let page = crate::journal::fixture::run(ledger.audit_range("from=250&to=251")).expect("range");
    assert!(page.contains(r#""returned_from":"250""#), "{page}");
    assert!(page.contains(r#""returned_to":"251""#), "{page}");
}
