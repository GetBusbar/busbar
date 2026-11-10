// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The amendment chain, pinned to rc1's (busbar-kernel-audit amend.rs, root durability/amend.rs): the frozen digest,
//! the `amend.v1` body, the held window's verification and the refusal that leaves no hole.

use super::*;
use crate::journal::Reader;

fn fact<'a>(name: &'a str, fields: &'a [&'a str]) -> ReadFact<'a> {
    ReadFact {
        reader: HOOK,
        name,
        principal: Some("pseudonym-1"),
        op: "chat.completion",
        fields,
        wall: 1_700_000_000,
    }
}

/// A chain of `count` accesses, each sealed and held on its own.
fn chain(count: usize) -> Amendments {
    let mut held = Amendments::default();
    for _ in 0..count {
        let sealed = held.seal(&[fact("compress", &["content"])]);
        held.hold(sealed.expect("a position is left"));
    }
    held
}

#[test]
fn an_access_digests_to_rc1s_frozen_hex() {
    let sealed = Amendments::default()
        .seal(&[fact("compress", &["messages", "system"])])
        .expect("a position is left");
    assert_eq!(sealed.len(), 1);
    assert_eq!((sealed[0].seq, sealed[0].prev.as_str()), (1, ""));
    assert_eq!(
        sealed[0].hash,
        "2a9ac567b083d3fc25768d98445737fb2aee7a20db291930467a7abbfa83944b"
    );
}

#[test]
fn an_amendments_journal_body_is_rc1s_amend_v1() {
    let sealed = Amendments::default()
        .seal(&[
            fact("compress", &["content", "identity"]),
            ReadFact {
                reader: EXPORT,
                principal: None,
                ..fact("siem", &[])
            },
        ])
        .expect("positions are left");
    let body = sealed[0].body();
    let mut r = Reader::new(&body);
    assert_eq!(r.text(), Some("amend.v1"));
    assert_eq!(r.num(), Some(1));
    assert_eq!(r.text(), Some(""));
    assert_eq!(r.text(), Some(sealed[0].hash.as_str()));
    for text in [
        "access",
        "hook",
        "compress",
        "principal",
        "pseudonym-1",
        "chat.completion",
    ] {
        assert_eq!(r.text(), Some(text));
    }
    assert_eq!(r.num(), Some(2));
    assert_eq!(r.text(), Some("content"));
    assert_eq!(r.text(), Some("identity"));
    assert_eq!(r.num(), Some(1_700_000_000));
    assert!(r.done());

    let body = sealed[1].body();
    let mut r = Reader::new(&body);
    assert_eq!(r.text(), Some("amend.v1"));
    assert_eq!(r.num(), Some(2));
    assert_eq!(r.text(), Some(sealed[0].hash.as_str()));
    assert_eq!(r.text(), Some(sealed[1].hash.as_str()));
    for text in ["access", "export", "siem", "arrival", "", "chat.completion"] {
        assert_eq!(r.text(), Some(text));
    }
    assert_eq!(r.num(), Some(0));
    assert_eq!(r.num(), Some(1_700_000_000));
    assert!(r.done());
}

#[test]
fn a_batch_that_is_not_held_leaves_the_chain_where_it_was() {
    let mut held = chain(1);
    let refused = held.seal(&[fact("a", &["content"])]).expect("sealed");
    let again = held.seal(&[fact("b", &["content"])]).expect("sealed");
    assert_eq!((refused[0].seq, again[0].seq), (2, 2));
    assert_eq!(refused[0].prev, again[0].prev);
    held.hold(again);
    assert_eq!(held.verify(), None);
}

#[test]
fn an_exhausted_sequence_refuses_the_batch_whole() {
    let held = Amendments {
        last: u64::MAX - 2,
        ..Amendments::default()
    };
    assert!(held.seal(&[fact("a", &[])]).is_some());
    assert!(held.seal(&[fact("a", &[]), fact("b", &[])]).is_none());
}

#[test]
fn verify_names_each_break_in_rc1s_words() {
    assert_eq!(chain(0).verify(), None);
    assert_eq!(chain(3).verify(), None);
    let mut edited = chain(3);
    edited.recent[1].name = "other".to_owned();
    assert_eq!(
        edited.verify().as_deref(),
        Some("the audit record at index 2 does not hash to its own fields — it was EDITED")
    );
    let mut removed = chain(3);
    removed.recent.remove(1);
    assert_eq!(
        removed.verify().as_deref(),
        Some("the audit record at index 2 does not point at its predecessor — a record was INSERTED, REMOVED or REORDERED here")
    );
    let mut renumbered = chain(3);
    renumbered.recent[2].seq = 7;
    assert_eq!(
        renumbered.verify().as_deref(),
        Some("the audit record at index 3 points at its predecessor but is numbered 7 where 3 follows — it was RENUMBERED")
    );
    let mut truncated = chain(3);
    truncated.recent.pop_back();
    assert_eq!(
        truncated.verify().as_deref(),
        Some("the audit record at index 2 does not point at its predecessor — a record was INSERTED, REMOVED or REORDERED here")
    );
}

#[test]
fn the_window_holds_the_newest_thousand_and_still_verifies() {
    let mut held = chain(1_001);
    assert_eq!(held.recent.len(), 1_000);
    assert_eq!(held.recent.front().map(|a| a.seq), Some(2));
    assert_eq!(held.verify(), None);
    // rc1 checks every link of a released window before any digest.
    held.recent[0].name = "other".to_owned();
    assert_eq!(
        held.verify().as_deref(),
        Some("the audit record at index 1 does not hash to its own fields — it was EDITED")
    );
    held.recent[4].seq = 9;
    assert_eq!(
        held.verify().as_deref(),
        Some("the audit record at index 5 points at its predecessor but is numbered 9 where 6 follows — it was RENUMBERED")
    );
}

#[test]
fn a_read_no_journal_keeps_is_unconfirmed_and_leaves_no_hole() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    let read = |facts: &[ReadFact<'_>]| {
        busbar_host::carriers::complete(ledger.record_reads(facts)).expect("a runtime")
    };
    assert_eq!(read(&[]), Ok(()));
    assert_eq!(read(&[fact("a", &["content"])]), Err(Unconfirmed));
    let state = ledger.state();
    assert_eq!(state.amendments.last, 0);
    assert!(state.amendments.recent.is_empty());
    assert!(state.chain.pending.is_empty());
}

#[test]
fn verify_lists_a_broken_amendment_chain_before_the_audit_chain() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    assert!(!ledger.verify().contains("amendment chain"));
    let mut broken = chain(1);
    broken.recent[0].hash = "0".repeat(64);
    ledger.state().amendments = broken;
    let verified = ledger.verify();
    assert!(
        verified.contains(r#""findings":["amendment chain: the audit record at index 1 does not hash to its own fields"#),
        "{verified}"
    );
    assert!(verified.contains(r#""ok":false"#), "{verified}");
}

#[test]
fn a_hook_is_recorded_with_exactly_what_it_is_handed() {
    assert_eq!(hook_fields(true, true), ["content", "identity"]);
    assert_eq!(hook_fields(true, false), ["content"]);
    assert_eq!(hook_fields(false, true), ["identity"]);
    assert!(hook_fields(false, false).is_empty());
}

#[test]
fn a_hook_handed_nothing_records_nothing_and_one_handed_content_needs_its_record() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    let read = |names: &[&str], content, identity| {
        let reads = ledger.hook_reads(names, Some("vk_a"), "openai", content, identity);
        busbar_host::carriers::complete(reads).expect("a runtime")
    };
    assert_eq!(read(&["h"], false, false), Ok(()));
    assert_eq!(read(&[], true, true), Ok(()));
    assert_eq!(read(&["h"], true, false), Err(Unconfirmed));
    assert_eq!(read(&["h"], false, true), Err(Unconfirmed));
}

#[test]
fn an_export_read_is_recorded_for_each_sink_even_one_handed_no_member() {
    let ledger = Ledger::new(Vec::new(), Vec::new());
    let read = |handed: &[(&str, Vec<&str>)]| {
        busbar_host::carriers::complete(ledger.export_reads("logs", handed)).expect("a runtime")
    };
    assert_eq!(read(&[]), Ok(()));
    assert_eq!(read(&[("siem", Vec::new())]), Err(Unconfirmed));
}

/// `ledger`'s record that each hook of `names` is lent the conversation.
fn lend(ledger: &Ledger, names: &[&str]) -> Result<(), Unconfirmed> {
    crate::journal::fixture::run(ledger.hook_reads(names, None, "openai", true, false))
}

/// The amendments `ledger` holds are the journal's first `count` frames, body for body, and they verify.
fn journaled(ledger: &Ledger, count: u64) {
    let journal = ledger.wal.get().expect("a journal");
    let frames = crate::journal::fixture::run(journal.frames_at(1, count + 1)).expect("frames");
    let state = ledger.state();
    let held = state.amendments.recent.iter();
    let held: Vec<_> = held.map(|a| (Class::Access, a.wall, a.body())).collect();
    let kept = frames.into_iter().map(|f| (f.class, f.wall, f.body));
    assert_eq!(kept.collect::<Vec<_>>(), held);
    assert_eq!(state.amendments.last, count);
    assert_eq!(state.amendments.verify(), None);
    assert!(state.chain.pending.is_empty());
}

#[test]
fn a_confirmed_read_is_in_the_journal_one_access_frame_a_hook() {
    let (ledger, _held) = super::super::chain::tests::kept("amend-confirmed");
    assert_eq!(lend(&ledger, &["a", "b"]), Ok(()));
    assert_eq!(lend(&ledger, &["c"]), Ok(()));
    journaled(&ledger, 3);
}

#[test]
fn a_read_whose_answer_is_lost_is_unconfirmed_and_stays_on_the_chain_once() {
    let (ledger, held) = super::super::chain::tests::kept("amend-lost");
    crate::audit::lock(&held).lose = 3;
    assert_eq!(lend(&ledger, &["a"]), Err(Unconfirmed));
    assert_eq!(lend(&ledger, &["b"]), Ok(()));
    journaled(&ledger, 2);
}

#[test]
fn a_batch_the_journal_refuses_is_unconfirmed_and_leaves_no_hole() {
    let (ledger, _held) = super::super::chain::tests::kept("amend-refused");
    // Refuse one indivisible run beyond this store's actual commit limit. The
    // shipped stores now fit more than 300 frames; a fixed count stopped testing
    // refusal when the host began honoring their declared output capacity.
    let journal = ledger.wal.get().expect("a journal");
    let (frames, _) = journal.limits();
    let oversized = vec!["a"; frames + 1];
    assert_eq!(lend(&ledger, &oversized), Err(Unconfirmed));
    assert_eq!(journal.sequence(), 0, "a refused run committed nothing");
    assert_eq!(ledger.state().amendments.last, 0);
    assert!(ledger.state().chain.pending.is_empty());
    assert_eq!(lend(&ledger, &["b"]), Ok(()));
    journaled(&ledger, 1);
}
