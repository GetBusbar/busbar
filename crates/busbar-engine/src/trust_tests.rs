// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Trust book security invariant tests (operator-only sightings, cross-generation rulings, ambiguous keys, JSON validation).

use super::*;
use busbar_plugin_sdk::records::{Records, Reply, Writer as _};

/// An Ed25519 SubjectPublicKeyInfo, standard base64 (public material an operator pins).
const ROOT: &str = "MCowBQYDK2VwAyEAwaeFsg2AcaNLErUxrLhnt8SnYLoWai+5JzdzFCWRelI=";

fn approval(fingerprint: Option<&str>) -> Approval {
    Approval {
        root: Some(ROOT.to_owned()),
        mechanism: Some("jws_issuer_key".to_owned()),
        fingerprint: fingerprint.map(str::to_owned),
        ..Approval::default()
    }
}

fn digest_text(byte: u8) -> String {
    text(&[byte; 32])
}

/// The memory-only decision and re-admission these tests drive (the store-kept ones are `decide` and
/// `readmit_kept`).
trait Rules {
    fn rule(
        &self,
        party: &str,
        item: Option<&str>,
        ruling: Ruling,
        reviewed: Reviewed<'_>,
    ) -> Result<KeyRow, Undecided>;
    fn readmit(&self, parties: &[(String, Approval)]);
}

impl Rules for TrustBook {
    fn rule(
        &self,
        party: &str,
        item: Option<&str>,
        ruling: Ruling,
        reviewed: Reviewed<'_>,
    ) -> Result<KeyRow, Undecided> {
        let fact = self.plan(party, item, ruling, reviewed)?;
        self.apply(&fact)
    }

    fn readmit(&self, parties: &[(String, Approval)]) {
        self.readmit_kept(parties, &[], &self.epochs());
    }
}

#[test]
fn a_sighting_is_the_operators_act_and_names_one_member() {
    assert!(
        sighting(false, true, Some(0)).is_err(),
        "a caller's W_SIGHT reaches no member"
    );
    assert!(
        sighting(true, true, None).is_err(),
        "an operator sighting names its member"
    );
    assert_eq!(sighting(true, true, Some(3)), Ok(Some(3)));
    assert_eq!(sighting(false, false, None), Ok(None));
    assert_eq!(sighting(true, false, Some(1)), Ok(None));
}

#[test]
fn a_revoke_outlives_a_changed_declaration_and_a_ruling_the_same_one() {
    let book = TrustBook::labelled("", &[("a".to_owned(), approval(None))]);
    book.sight("a", None, &[("card", [7; 32])]);
    let card = digest_text(7);
    assert!(book
        .rule("a", Some("card"), Ruling::Approve, Some(&card))
        .is_ok());
    book.readmit(&[("a".to_owned(), approval(None))]);
    assert_eq!(
        book.serves("a", Some(("card", None))),
        DISTRUST_NONE,
        "the same pin keeps the approval"
    );
    assert!(book.rule("a", None, Ruling::Revoke, None).is_ok());
    book.readmit(&[("a".to_owned(), approval(Some(&digest_text(1))))]);
    assert_eq!(
        book.serves("a", None),
        DISTRUST_NOT_APPROVED,
        "a revoke is never undone by a changed declaration"
    );
}

#[test]
fn a_quarantine_carried_over_a_reload_is_never_approved_unseen() {
    let pin = digest_text(1);
    let book = TrustBook::labelled("", &[("a".to_owned(), approval(Some(&pin)))]);
    book.sight("a", Some([1; 32]), &[]);
    assert!(book.rule("a", None, Ruling::Approve, Some(&pin)).is_ok());
    book.sight("a", Some([2; 32]), &[]);
    assert_eq!(book.serves("a", None), DISTRUST_QUARANTINED);
    book.readmit(&[("a".to_owned(), approval(Some(&pin)))]);
    assert_eq!(
        book.serves("a", None),
        DISTRUST_QUARANTINED,
        "the quarantine is carried"
    );
    assert_eq!(
        book.rule("a", None, Ruling::Approve, None),
        Err(Undecided::Stale),
        "a quarantined key approved as never sighted"
    );
}

#[test]
fn a_sighting_binds_only_the_member_in_hand() {
    let book = TrustBook::labelled(
        "",
        &[
            ("billing".to_owned(), approval(None)),
            ("other".to_owned(), approval(None)),
        ],
    );
    let mut items = Reply::new();
    items
        .put_pair(p::tag::TR_ITEM, "card", &[9; 32])
        .expect("fits");
    let mut asked = Asked::default();
    let rest = asked.take(PlaneOut::Sight {
        party: "other",
        flags: 0,
        catalog: None,
        manifest_doc: None,
        items: Records::new(items.as_bytes()),
    });
    assert!(rest.is_none());
    asked.answer(&book, Some("billing")).expect("answered");
    assert!(
        book.state("other").2.is_empty(),
        "another party's sighting is not recorded"
    );
}

#[test]
fn a_key_naming_two_rows_is_ambiguous_at_any_split() {
    let book = TrustBook::labelled(
        "",
        &[
            ("a".to_owned(), approval(None)),
            ("a/b".to_owned(), approval(None)),
        ],
    );
    book.sight("a", None, &[("b/c", [3; 32])]);
    book.sight("a/b", None, &[("c", [4; 32])]);
    assert_eq!(book.key("a/b/c"), Err(Undecided::Ambiguous));
}

#[test]
fn a_signatures_document_is_json() {
    let book = TrustBook::labelled("", &[("a".to_owned(), approval(None))]);
    let (verdict, _) = book.verify("a", b"payload", b"- {protected: x, signature: y}\n");
    assert_eq!(verdict, SIGNED_MALFORMED_SIGNATURE);
}

#[test]
fn a_kept_ruling_and_quarantine_have_rc1s_keys_and_row_shape() {
    assert_eq!(
        ruling_key("a2a", "billing", Some("card")),
        b"R\0\0\0\x03a2a\0\0\0\x07billing\0\0\0\x04card".to_vec()
    );
    assert_eq!(
        ruling_key("a2a", "billing", None),
        b"R\0\0\0\x03a2a\0\0\0\x07billing".to_vec()
    );
    assert_eq!(
        quarantine_key("a2a", "billing"),
        b"Da2a\x1fbilling".to_vec()
    );
    let fact = Fact {
        party: "billing".to_owned(),
        item: Some("card".to_owned()),
        approved: Some(digest_text(7)),
        demoted: false,
        declared: approval(None),
    };
    let row = ruling_json("a2a", &fact, Decider::Principal("admin"), 10, None);
    assert_eq!(
        row,
        format!(
            r#"{{"instance":"a2a","counterparty":"billing","item":"card","approved":"{}","declared":{{"mechanism":"jws_issuer_key","root":true,"peer_key":false,"key":"{ROOT}","fingerprint":null}},"demoted":false,"decided_by":{{"kind":"principal","id":"admin"}},"decided_at":10}}"#,
            digest_text(7)
        )
    );
    assert_eq!(
        quarantine_json("a2a", "billing", 5),
        r#"{"server":"a2a\u001fbilling","reason":"quarantined","recorded_at":5}"#
    );
}

#[test]
fn kept_rows_replay_over_the_same_declaration_and_never_over_a_newer_decision() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(None))]);
    book.sight("billing", None, &[("card", [7; 32])]);
    let read_at = book.epochs();
    let fact = Fact {
        party: "billing".to_owned(),
        item: Some("card".to_owned()),
        approved: Some(digest_text(7)),
        demoted: false,
        declared: approval(None),
    };
    let kept = ruling_json("a2a", &fact, Decider::Principal("admin"), 10, None);
    let elsewhere = Fact {
        declared: approval(Some(&digest_text(1))),
        ..fact.clone()
    };
    let other = ruling_json("a2a", &elsewhere, Decider::Principal("admin"), 10, None);
    book.replay(
        &[(
            ruling_key("a2a", "billing", Some("card")),
            other.into_bytes(),
        )],
        &read_at,
    );
    assert_eq!(
        book.serves("billing", Some(("card", None))),
        DISTRUST_NOT_APPROVED,
        "another declaration's ruling"
    );
    book.replay(
        &[(
            ruling_key("a2a", "billing", Some("card")),
            kept.clone().into_bytes(),
        )],
        &read_at,
    );
    assert_eq!(
        book.serves("billing", Some(("card", None))),
        DISTRUST_NONE,
        "the kept approval replays"
    );
    let read_at = book.epochs();
    assert!(book
        .rule(
            "billing",
            Some("card"),
            Ruling::Revoke,
            Some(&digest_text(7))
        )
        .is_ok());
    book.replay(
        &[(
            ruling_key("a2a", "billing", Some("card")),
            kept.into_bytes(),
        )],
        &read_at,
    );
    assert_eq!(
        book.serves("billing", Some(("card", None))),
        DISTRUST_NOT_APPROVED,
        "a row read before a newer decision never undoes it"
    );
    let quarantined = quarantine_json("a2a", "billing", 5);
    book.replay(
        &[(quarantine_key("a2a", "billing"), quarantined.into_bytes())],
        &book.epochs(),
    );
    assert_eq!(
        book.serves("billing", None),
        DISTRUST_QUARANTINED,
        "a kept quarantine replays"
    );
}

#[test]
fn a_refused_destination_is_one_row_per_window_carrying_its_repeats() {
    let mut latch = Unverified::default();
    let first = latch.admit(100, "a2a", "billing", "not_approved");
    assert_eq!(
        first.as_deref(),
        Some("plane=a2a destination=billing why=not_approved")
    );
    assert_eq!(latch.admit(110, "a2a", "billing", "not_approved"), None);
    assert_eq!(latch.admit(120, "a2a", "billing", "not_approved"), None);
    assert_eq!(
        latch
            .admit(161, "a2a", "billing", "not_approved")
            .as_deref(),
        Some("plane=a2a destination=billing why=not_approved;suppressed=2")
    );
}

#[test]
fn held_back_refusals_are_written_once_their_window_passes_and_at_the_drain() {
    let mut latch = Unverified::default();
    assert!(latch.admit(100, "a2a", "billing", "not_approved").is_some());
    assert_eq!(latch.admit(110, "a2a", "billing", "not_approved"), None);
    assert!(
        latch.owed(120, false).is_empty(),
        "the window is still open"
    );
    assert_eq!(
        latch.owed(161, false),
        vec!["plane=a2a destination=billing why=not_approved;suppressed=1".to_owned()]
    );
    assert!(latch.owed(500, false).is_empty(), "nothing is owed twice");
    assert_eq!(
        latch.admit(600, "a2a", "billing", "not_approved"),
        None.or(Some(
            "plane=a2a destination=billing why=not_approved".to_owned()
        ))
    );
    assert_eq!(latch.admit(601, "a2a", "billing", "not_approved"), None);
    assert_eq!(
        latch.owed(602, true),
        vec!["plane=a2a destination=billing why=not_approved;suppressed=1".to_owned()],
        "the drain writes every count left"
    );
}

#[test]
fn a_counterparty_the_read_did_not_know_replays_its_kept_rows() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(None))]);
    book.sight("billing", None, &[("card", [7; 32])]);
    let fact = Fact {
        party: "billing".to_owned(),
        item: Some("card".to_owned()),
        approved: Some(digest_text(7)),
        demoted: false,
        declared: approval(None),
    };
    let kept = ruling_json("a2a", &fact, Decider::Principal("admin"), 10, None);
    let read_at = std::collections::BTreeMap::new();
    book.replay(
        &[(
            ruling_key("a2a", "billing", Some("card")),
            kept.into_bytes(),
        )],
        &read_at,
    );
    assert_eq!(book.serves("billing", Some(("card", None))), DISTRUST_NONE);
}

#[test]
fn a_generation_is_readmitted_with_its_kept_rows_in_one_step() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(None))]);
    book.sight("billing", None, &[("card", [7; 32])]);
    let read_at = book.epochs();
    let fact = Fact {
        party: "billing".to_owned(),
        item: Some("card".to_owned()),
        approved: Some(digest_text(7)),
        demoted: false,
        declared: approval(None),
    };
    let kept = ruling_json("a2a", &fact, Decider::Principal("admin"), 10, None);
    let rows = [(
        ruling_key("a2a", "billing", Some("card")),
        kept.into_bytes(),
    )];
    book.readmit_kept(&[("billing".to_owned(), approval(None))], &rows, &read_at);
    assert_eq!(book.serves("billing", Some(("card", None))), DISTRUST_NONE);
}

/// A `card` approval in the declaration, under the same pin as [`approval`].
fn declaring(card: u8) -> Approval {
    Approval {
        items: vec![("card".to_owned(), digest_text(card))],
        ..approval(None)
    }
}

#[test]
fn a_kept_counterparty_revocation_outlives_a_changed_declaration_and_a_restart() {
    let fact = Fact {
        party: "billing".to_owned(),
        item: None,
        approved: None,
        demoted: false,
        declared: approval(Some(&digest_text(1))),
    };
    let kept = ruling_json("a2a", &fact, Decider::Principal("admin"), 10, None);
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), declaring(7))]);
    book.replay(
        &[(ruling_key("a2a", "billing", None), kept.into_bytes())],
        &book.epochs(),
    );
    let subject = book.subjects().pop().expect("one counterparty");
    assert!(
        subject.revoked,
        "a restart under another declaration never undoes a revoke"
    );
    assert_eq!(book.destination("billing"), DISTRUST_NOT_APPROVED);
    assert_eq!(
        book.serves("billing", Some(("card", Some([7; 32])))),
        DISTRUST_NOT_APPROVED,
        "a configured item approval serves nothing of a revoked counterparty"
    );
}

#[test]
fn a_counterparty_is_due_until_its_catalogue_is_sighted_and_when_the_clock_goes_back() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(None))]);
    assert!(book.due("billing", 1_000), "never sighted");
    book.sight_at("billing", None, &[("card", [7; 32])], 1_000);
    assert!(
        book.due("billing", 1_000),
        "an item alone stamps no re-verification"
    );
    book.sight_at("billing", Some([1; 32]), &[], 1_000);
    assert!(
        !book.due("billing", u64::MAX),
        "a zero cadence re-verifies only an unsighted one"
    );
    assert!(book.due("billing", 999), "the clock went backwards");
    assert!(!book.due("stranger", 1_000), "no such counterparty");
}

#[test]
fn every_drift_is_counted_and_a_recovery_before_the_drift_is_disbelieved() {
    let pin = digest_text(1);
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(Some(&pin)))]);
    book.sight_at("billing", Some([1; 32]), &[], 10);
    assert!(book
        .rule("billing", None, Ruling::Approve, Some(&pin))
        .is_ok());
    book.sight_at("billing", Some([2; 32]), &[], 20);
    book.sight_at("billing", Some([3; 32]), &[], 30);
    let subject = book.subjects().pop().expect("one counterparty");
    assert_eq!(
        (
            subject.last_checked_ms,
            subject.last_drift_ms,
            subject.drift_observations
        ),
        (Some(30), Some(30), 2)
    );
    book.sight_at("billing", Some([1; 32]), &[], 29);
    assert_eq!(
        book.serves("billing", None),
        DISTRUST_QUARANTINED,
        "a clean answer from before the drift clears nothing"
    );
    book.sight_at("billing", Some([1; 32]), &[], 30);
    assert_eq!(book.serves("billing", None), DISTRUST_NONE);
}

#[test]
fn a_sighting_skips_only_the_item_it_may_not_hold() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(None))]);
    let long = "n".repeat(MAX_NAMED + 1);
    let taken = book.sight_at(
        "billing",
        None,
        &[("a", [1; 32]), (&long, [2; 32]), ("b", [3; 32])],
        10,
    );
    assert!(!taken, "the sighting was not recorded whole");
    let names: Vec<String> = book
        .state("billing")
        .2
        .into_iter()
        .map(|(n, ..)| n)
        .collect();
    assert_eq!(names, ["a", "b"]);
    assert!(!book.sight_at("stranger", None, &[], 10));
}

#[test]
fn a_reload_approving_a_demoted_item_at_another_digest_decides_it() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), declaring(1))]);
    book.sight_at("billing", None, &[("card", [2; 32])], 10);
    assert_eq!(
        book.serves("billing", Some(("card", None))),
        DISTRUST_CHANGED
    );
    book.readmit(&[("billing".to_owned(), declaring(1))]);
    assert_eq!(
        book.serves("billing", Some(("card", Some([1; 32])))),
        DISTRUST_CHANGED,
        "the same approval keeps its demotion"
    );
    book.readmit(&[("billing".to_owned(), declaring(2))]);
    assert_eq!(book.serves("billing", Some(("card", None))), DISTRUST_NONE);
}

#[test]
fn a_decision_made_under_a_declaration_that_changed_is_stale() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(None))]);
    book.sight_at("billing", None, &[("card", [7; 32])], 10);
    let card = digest_text(7);
    let fact = book
        .plan("billing", Some("card"), Ruling::Approve, Some(&card))
        .expect("ruled");
    let moved = Approval {
        mechanism: Some("other".to_owned()),
        ..approval(None)
    };
    book.readmit(&[("billing".to_owned(), moved)]);
    assert_eq!(book.apply(&fact), Err(Undecided::Stale));
    assert_eq!(
        book.serves("billing", Some(("card", Some([7; 32])))),
        DISTRUST_NOT_APPROVED
    );
}

#[test]
fn a_kept_row_that_is_not_its_keys_is_refused() {
    let row = quarantine_json("a2a", "billing", 5).into_bytes();
    assert!(identified(&quarantine_key("a2a", "billing"), &row));
    assert!(!identified(&quarantine_key("a2a", "other"), &row));
    assert!(!identified(&quarantine_key("a2a", "billing"), b"{"));
    assert!(!identified(b"X", &row), "an unknown record");
}

#[test]
fn a_sighting_stated_at_the_end_is_recorded_only_for_a_reply_read_whole() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(None))]);
    let stated = || {
        let mut items = Reply::new();
        items
            .put_pair(p::tag::TR_ITEM, "card", &[9; 32])
            .expect("fits");
        let mut asked = Asked::default();
        let rest = asked.take(PlaneOut::Sight {
            party: "billing",
            flags: 0,
            catalog: Some([1; 32]),
            manifest_doc: None,
            items: Records::new(items.as_bytes()),
        });
        assert!(rest.is_none());
        asked
    };
    stated().ended(&book, "billing", false).expect("ended");
    assert!(book.due("billing", now_ms()), "the reply was cut short");
    stated().ended(&book, "other", true).expect("ended");
    assert!(book.due("billing", now_ms()), "another member's listing");
    stated().ended(&book, "billing", true).expect("ended");
    assert_eq!(book.state("billing").1, Some([1; 32]));
    assert_eq!(book.state("billing").2.len(), 1);
}

/// The kept trust rows of `core`, by key.
fn fix1_rows(core: &CoreStore) -> BTreeMap<Vec<u8>, String> {
    let rows = crate::journal::fixture::run(kept_rows(core)).expect("the kept rows");
    rows.into_iter()
        .map(|(key, row)| (key, String::from_utf8(row).expect("a JSON row")))
        .collect()
}

/// A book kept by `core` whose `billing` is pinned and approved at digest 1.
fn fix1_pinned(core: &Arc<CoreStore>) -> TrustBook {
    let pin = digest_text(1);
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(Some(&pin)))]);
    book.attach(core);
    book.sight_at("billing", Some([1; 32]), &[], 10);
    book.rule("billing", None, Ruling::Approve, Some(&pin))
        .expect("approved");
    book
}

#[test]
fn fix1_an_older_flush_never_lands_over_a_newer_one() {
    use crate::journal::fixture::{run, store};
    let (core, held) = store("fix1-trust-flush-order");
    let book = Arc::new(fix1_pinned(&core));
    book.sight_at("billing", Some([2; 32]), &[], 20);
    run(book.flush());
    book.sight_at("billing", Some([1; 32]), &[], 30);
    let (arrived, go) = crate::lock_of(&held).hold();
    let older = Arc::clone(&book);
    let first = std::thread::spawn(move || run(older.flush()));
    arrived.recv().expect("the recovery's delete is in flight");
    book.sight_at("billing", Some([3; 32]), &[], 40);
    let newer = Arc::clone(&book);
    let second = std::thread::spawn(move || run(newer.flush()));
    std::thread::sleep(std::time::Duration::from_millis(200));
    go.send(()).expect("the delete goes on");
    first.join().expect("the older flush");
    second.join().expect("the newer flush");
    assert_eq!(book.serves("billing", None), DISTRUST_QUARANTINED);
    assert!(
        fix1_rows(&core).contains_key(&quarantine_key("a2a", "billing")),
        "the live quarantine is kept"
    );
}

#[test]
fn fix1_a_decision_supersedes_a_queued_demotion() {
    use crate::journal::fixture::{run, store};
    let (core, _held) = store("fix1-trust-queued-demotion");
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(None))]);
    book.attach(&core);
    let approve = |byte: u8| {
        let seen = digest_text(byte);
        let key = ("billing", Some("card"));
        run(book.decide(key, Ruling::Approve, Some(&seen), ("admin", None))).expect("approved");
    };
    book.sight_at("billing", None, &[("card", [7; 32])], 10);
    approve(7);
    book.sight_at("billing", None, &[("card", [8; 32])], 20);
    approve(8);
    run(book.flush());
    let rows = fix1_rows(&core);
    let row = rows
        .get(&ruling_key("a2a", "billing", Some("card")))
        .expect("the ruling is kept");
    assert!(
        row.contains(r#""demoted":false"#),
        "the older demotion replaced the decision: {row}"
    );
}

#[test]
fn fix1_an_approval_supersedes_a_queued_quarantine() {
    use crate::journal::fixture::{run, store};
    let (core, _held) = store("fix1-trust-queued-quarantine");
    let book = fix1_pinned(&core);
    book.sight_at("billing", Some([2; 32]), &[], 20);
    let seen = digest_text(2);
    let key = ("billing", None);
    run(book.decide(key, Ruling::Approve, Some(&seen), ("admin", None))).expect("approved");
    run(book.flush());
    assert_eq!(book.serves("billing", None), DISTRUST_NONE);
    assert!(
        !fix1_rows(&core).contains_key(&quarantine_key("a2a", "billing")),
        "a restart would quarantine what the operator approved"
    );
}

#[test]
fn fix1_a_catalogue_that_moved_under_its_approval_stays_quarantined() {
    use crate::journal::fixture::{run, store};
    let (core, _held) = store("fix1-trust-moved");
    let book = fix1_pinned(&core);
    book.sight_at("billing", Some([2; 32]), &[], 20);
    let seen = digest_text(2);
    let fact = book
        .plan("billing", None, Ruling::Approve, Some(&seen))
        .expect("planned");
    book.sight_at("billing", Some([3; 32]), &[], 30);
    book.apply(&fact).expect("applied");
    assert_eq!(
        book.serves("billing", None),
        DISTRUST_QUARANTINED,
        "a catalogue nobody reviewed is never served"
    );
    run(book.flush());
    assert!(
        fix1_rows(&core).contains_key(&quarantine_key("a2a", "billing")),
        "the quarantine outlives a restart"
    );
    let seen = digest_text(3);
    book.rule("billing", None, Ruling::Approve, Some(&seen))
        .expect("approved as sighted");
    assert_eq!(book.serves("billing", None), DISTRUST_NONE);
}

#[test]
fn fix1_an_item_revocation_outlives_a_changed_declaration() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), approval(None))]);
    book.sight_at("billing", None, &[("card", [7; 32])], 10);
    let seen = digest_text(7);
    book.rule("billing", Some("card"), Ruling::Revoke, Some(&seen))
        .expect("revoked");
    let moved = Approval {
        mechanism: Some("other".to_owned()),
        ..declaring(7)
    };
    book.readmit(&[("billing".to_owned(), moved)]);
    assert_eq!(
        book.serves("billing", Some(("card", Some([7; 32])))),
        DISTRUST_NOT_APPROVED,
        "a reload under another declaration never undoes an item's revoke"
    );
}

#[test]
fn fix1_a_kept_item_revocation_replays_under_another_declaration() {
    let fact = Fact {
        party: "billing".to_owned(),
        item: Some("card".to_owned()),
        approved: None,
        demoted: false,
        declared: approval(Some(&digest_text(1))),
    };
    let kept = ruling_json("a2a", &fact, Decider::Principal("admin"), 10, None);
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), declaring(7))]);
    book.replay(
        &[(
            ruling_key("a2a", "billing", Some("card")),
            kept.into_bytes(),
        )],
        &book.epochs(),
    );
    assert_eq!(
        book.serves("billing", Some(("card", Some([7; 32])))),
        DISTRUST_NOT_APPROVED,
        "a restart under another declaration never undoes an item's revoke"
    );
}

#[test]
fn fix1_an_item_it_may_not_hold_hides_no_drift_after_it() {
    let book = TrustBook::labelled("a2a", &[("billing".to_owned(), declaring(1))]);
    let long = "n".repeat(MAX_NAMED + 1);
    let items = [(long.as_str(), [2; 32]), ("card", [2; 32])];
    assert!(!book.sight_at("billing", None, &items, 10));
    assert_eq!(
        book.serves("billing", Some(("card", None))),
        DISTRUST_CHANGED
    );
}

#[test]
fn fix1_a_demoted_operator_approval_stays_demoted_after_a_restart() {
    use crate::journal::fixture::{run, store};
    let (core, _held) = store("fix1-trust-demoted-approval");
    let parties = [("billing".to_owned(), approval(None))];
    let book = TrustBook::labelled("a2a", &parties);
    book.attach(&core);
    book.sight_at("billing", None, &[("card", [1; 32])], 10);
    let seen = digest_text(1);
    let key = ("billing", Some("card"));
    run(book.decide(key, Ruling::Approve, Some(&seen), ("admin", None))).expect("approved");
    book.sight_at("billing", None, &[("card", [2; 32])], 20);
    run(book.flush());
    let rows = run(kept_rows(&core)).expect("the kept rows");
    let restarted = TrustBook::labelled("a2a", &parties);
    restarted.replay(&rows, &restarted.epochs());
    assert_eq!(
        restarted.serves("billing", Some(("card", Some([1; 32])))),
        DISTRUST_CHANGED,
        "the restart forgot the approval its demotion was of"
    );
}

#[test]
fn fix1_a_quarantine_read_before_an_approval_never_undoes_it() {
    let (core, _held) = crate::journal::fixture::store("fix1-trust-stale-quarantine");
    let book = fix1_pinned(&core);
    book.sight_at("billing", Some([2; 32]), &[], 20);
    let read_at = book.epochs();
    let row = quarantine_json("a2a", "billing", 0).into_bytes();
    let seen = digest_text(2);
    book.rule("billing", None, Ruling::Approve, Some(&seen))
        .expect("approved");
    book.replay(&[(quarantine_key("a2a", "billing"), row)], &read_at);
    assert_eq!(book.serves("billing", None), DISTRUST_NONE);
}

#[test]
fn fix1_a_flapping_counterparty_crowds_out_no_other_owed_row() {
    use crate::journal::fixture::{run, store};
    let (core, held) = store("fix1-trust-flapping");
    let pin = digest_text(1);
    let parties = [
        ("billing".to_owned(), approval(Some(&pin))),
        ("other".to_owned(), declaring(1)),
    ];
    let book = TrustBook::labelled("a2a", &parties);
    book.attach(&core);
    book.sight_at("billing", Some([1; 32]), &[], 10);
    book.rule("billing", None, Ruling::Approve, Some(&pin))
        .expect("approved");
    for at in 0..2_100_u64 {
        book.sight_at("billing", Some([2; 32]), &[], 20 + 2 * at);
        book.sight_at("billing", Some([1; 32]), &[], 21 + 2 * at);
    }
    book.sight_at("other", None, &[("card", [2; 32])], 9_000);
    crate::lock_of(&held).lose = u32::MAX;
    run(book.flush());
    {
        let mut kept = crate::lock_of(&held);
        kept.lose = 0;
        kept.rows.clear();
    }
    run(book.flush());
    assert!(
        fix1_rows(&core).contains_key(&ruling_key("a2a", "other", Some("card"))),
        "the demotion is still owed once the store is back"
    );
}

/// What a counterparty no longer offers, and nobody ruled on, makes room for what it offers now.
#[test]
fn a_full_book_drops_the_items_a_party_no_longer_offers() {
    let book = TrustBook::labelled("", &[("a".to_owned(), approval(None))]);
    let names: Vec<String> = (0..MAX_ITEMS).map(|n| format!("n{n}")).collect();
    let offered: Vec<_> = names.iter().map(|n| (n.as_str(), [7; 32])).collect();
    assert!(book.sight("a", None, &offered), "as many as are held");
    let seen = digest_text(7);
    book.rule("a", Some("n9"), Ruling::Approve, Some(&seen))
        .expect("approved");

    assert!(book.sight("a", None, &[("new", [8; 32])]), "it is held");
    let rows = book.rows();
    let held = |item: &str| rows.iter().any(|row| row.item.as_deref() == Some(item));
    assert!(
        held("new") && held("n9"),
        "the new one and the approved one"
    );
    assert!(!held("n1"), "one it stopped offering");
    assert_eq!(book.serves("a", Some(("n9", None))), DISTRUST_NONE);
}

#[test]
fn cached_wall_ms_tracks_wall_clock() {
    busbar_plugin_sdk::host_side::refresh_mono_ns();
    let live = now_ms();
    let cached = cached_wall_ms();
    assert!(cached.abs_diff(live) < 250);
    // Repeated calls with an unchanged monotonic reading re-anchor after 64 observations.
    std::thread::sleep(std::time::Duration::from_millis(40));
    let mut latest = cached;
    for _ in 0..70 {
        latest = cached_wall_ms();
    }
    assert!(latest >= cached + 20, "still {cached} after 70 calls");
    assert!(latest.abs_diff(now_ms()) < 250);
    busbar_plugin_sdk::host_side::clear_mono_cache();
    let after = cached_wall_ms();
    assert!(after >= cached.saturating_sub(250));
}

#[test]
fn jcs_canonical_and_sha256_normalize_key_order_and_whitespace() {
    let a = br#"{ "z" : 1 , "a" : [ true , false , null , { "b" : "hi\n" , "a" : 0 } ] }"#;
    let b = br#"{"a":[true,false,null,{"a":0,"b":"hi\n"}],"z":1}"#;
    let canon_a = jcs_canonical(a).expect("valid json");
    let canon_b = jcs_canonical(b).expect("valid json");
    assert_eq!(canon_a, canon_b);
    assert_eq!(jcs_sha256(a).expect("hash"), jcs_sha256(b).expect("hash"));
    assert!(jcs_canonical(b"not-json").is_err());
}

#[test]
fn verify_ttl_expiry_zero_every_call_monotonic_guard_and_recovery_backoff() {
    let pin = digest_text(1);
    let book = TrustBook::labelled("decisions", &[("m1".to_owned(), approval(Some(&pin)))]);
    book.sight_at("m1", Some([1; 32]), &[], 1_000);
    // Default TTL for pinned counterparty is 5s (5_000 ms).
    assert!(!book.due("m1", 5_999));
    assert!(book.due("m1", 6_000));

    // Explicit `0s` means due on every call even at the same timestamp.
    book.set_verify_policies(&[("m1".to_owned(), Some(0), None)]);
    assert!(book.due("m1", 1_000));

    // Explicit `recovery_backoff: 30s` throttles re-probes after a probe failure while failing closed.
    book.rule("m1", None, Ruling::Approve, Some(&pin))
        .expect("approve");
    book.set_verify_policies(&[("m1".to_owned(), Some(5_000), Some(30_000))]);
    book.record_probe_failure("m1", 10_000);
    assert!(book.is_stale("m1"));
    assert_eq!(book.destination("m1"), DISTRUST_UNSIGHTED);
    assert!(!book.due("m1", 20_000), "throttled inside recovery_backoff");
    assert!(book.due("m1", 40_000), "due again after recovery_backoff");
}

#[test]
fn asked_hashes_raw_manifest_doc_and_handles_sight_stale() {
    let raw_doc = br#"{ "b": 2, "a": 1 }"#;
    let digest = jcs_sha256(raw_doc).expect("hash");
    let pin = text(&digest);
    let book = TrustBook::labelled("decisions", &[("m1".to_owned(), approval(Some(&pin)))]);
    book.rule("m1", None, Ruling::Approve, None)
        .expect("approve");

    let mut asked = Asked::default();
    assert!(asked
        .take(PlaneOut::Sight {
            party: "m1",
            flags: p::SIGHT_RAW_JSON,
            catalog: None,
            manifest_doc: Some(raw_doc),
            items: Records::new(&[]),
        })
        .is_none());
    asked.ended(&book, "m1", true).expect("ended");
    assert_eq!(book.destination("m1"), DISTRUST_NONE);

    // SIGHT_STALE marks stale even when `read == false`, without overwriting last_seen.
    let mut stale_asked = Asked::default();
    assert!(stale_asked
        .take(PlaneOut::Sight {
            party: "m1",
            flags: p::SIGHT_STALE,
            catalog: None,
            manifest_doc: None,
            items: Records::new(&[]),
        })
        .is_none());
    stale_asked.ended(&book, "m1", false).expect("ended");
    assert!(book.is_stale("m1"));
    assert_eq!(book.destination("m1"), DISTRUST_UNSIGHTED);
    assert_eq!(book.state("m1").1, Some(digest));
}

#[test]
fn single_flight_coalesces_concurrent_verify_waiters() {
    let book = Arc::new(TrustBook::labelled(
        "decisions",
        &[("m1".to_owned(), approval(None))],
    ));
    crate::journal::fixture::run(async {
        let leader = match book.begin_verify_flight("m1") {
            VerifyFlight::Leader(g) => g,
            VerifyFlight::Wait(_) => panic!("first caller must be leader"),
        };
        let waiter1 = match book.begin_verify_flight("m1") {
            VerifyFlight::Wait(n) => n,
            VerifyFlight::Leader(_) => panic!("second caller must wait"),
        };
        let waiter2 = match book.begin_verify_flight("m1") {
            VerifyFlight::Wait(n) => n,
            VerifyFlight::Leader(_) => panic!("third caller must wait"),
        };
        drop(leader);
        assert!(
            !waiter1.await && !waiter2.await,
            "dropped leader without complete() must fail waiters closed"
        );
        // After leader drops, a new caller becomes leader and complete() resolves waiters to true.
        let leader2 = match book.begin_verify_flight("m1") {
            VerifyFlight::Leader(g) => g,
            VerifyFlight::Wait(_) => panic!("new caller must be leader"),
        };
        let waiter3 = match book.begin_verify_flight("m1") {
            VerifyFlight::Wait(w) => w,
            VerifyFlight::Leader(_) => panic!("waiter must wait"),
        };
        leader2.complete();
        assert!(waiter3.await, "completed leader must resolve waiter true");
    });
}

#[test]
fn slow_probe_started_before_drift_cannot_lift_quarantine_and_catalog_wire_maps_to_name() {
    let pin = digest_text(1);
    let book = TrustBook::labelled("decisions", &[("m1".to_owned(), approval(Some(&pin)))]);
    book.sight_at("m1", Some([1; 32]), &[], 100);
    book.rule("m1", None, Ruling::Approve, Some(&pin))
        .expect("approve");
    // Drift at t=200 quarantines m1.
    book.sight_at("m1", Some([2; 32]), &[], 200);
    assert!(book.is_quarantined("m1"));
    // A slow sighting started at t=150 (before drift) finishing at t=250 must not lift quarantine.
    book.sight_at_started("m1", Some([1; 32]), &[], 250, 150);
    assert!(book.is_quarantined("m1"));
    // A sighting started at t=250 (after drift) lifts quarantine and maps wire `catalog-0` -> `m1`.
    let mut asked = Asked::default();
    assert!(asked
        .take(PlaneOut::Sight {
            party: "catalog-0",
            flags: 0,
            catalog: Some([1; 32]),
            manifest_doc: None,
            items: Records::new(&[]),
        })
        .is_none());
    asked
        .ended_for(&book, ("catalog-0", "m1"), true, Some(250))
        .expect("ended_for");
    assert!(!book.is_quarantined("m1"));
    assert_eq!(book.destination("m1"), DISTRUST_NONE);
}

#[test]
fn neutral_connect_required_body_includes_connect_url_when_present() {
    let with_url = crate::exchange::connect_required_body(Some(
        "https://gateway.example/auth/connect?state=abc",
    ));
    let parsed = json::parse_value(with_url.as_bytes()).expect("valid json");
    assert_eq!(
        parsed
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|v| v.as_str()),
        Some("connect_required")
    );
    assert_eq!(
        parsed
            .get("error")
            .and_then(|e| e.get("connect_url"))
            .and_then(|v| v.as_str()),
        Some("https://gateway.example/auth/connect?state=abc")
    );

    let without_url = crate::exchange::connect_required_body(None);
    let parsed_no = json::parse_value(without_url.as_bytes()).expect("valid json");
    assert!(parsed_no
        .get("error")
        .and_then(|e| e.get("connect_url"))
        .is_none());
}

#[test]
fn stale_or_demoted_item_approved_party_fails_closed() {
    let item_digest = digest_text(7);
    let mut app = Approval::default();
    app.items.push(("tool_a".to_owned(), item_digest));
    let book = TrustBook::labelled("mcp", &[("srv".to_owned(), app)]);
    book.sight_at("srv", None, &[("tool_a", [7; 32])], 1_000);
    assert_eq!(book.destination("srv"), DISTRUST_NONE);
    assert_eq!(book.serves("srv", Some(("tool_a", None))), DISTRUST_NONE);

    // Marking stale must fail closed on both party destination and item verdicts.
    book.mark_stale("srv", 2_000);
    assert_eq!(book.destination("srv"), DISTRUST_UNSIGHTED);
    assert_eq!(
        book.serves("srv", Some(("tool_a", None))),
        DISTRUST_UNSIGHTED
    );

    // A fresh items-only sighting clears stale and refreshes TTL for an items-only party.
    book.sight_at("srv", None, &[("tool_a", [7; 32])], 3_000);
    assert!(!book.is_stale("srv"));
    assert!(!book.due("srv", 4_000));
    assert_eq!(book.destination("srv"), DISTRUST_NONE);

    // Drift on the sole approved item demotes it and destination() must fail closed.
    book.sight_at("srv", None, &[("tool_a", [9; 32])], 9_000);
    assert_ne!(book.destination("srv"), DISTRUST_NONE);
}

#[test]
fn jcs_canonical_formats_es6_numbers_and_rejects_duplicate_keys() {
    assert_eq!(jcs_canonical(b"1.0").expect("1.0"), "1");
    assert_eq!(jcs_canonical(b"1e0").expect("1e0"), "1");
    assert_eq!(jcs_canonical(b"-0.0").expect("-0.0"), "0");
    assert_eq!(jcs_canonical(b"4.50").expect("4.50"), "4.5");
    assert_eq!(
        jcs_canonical(b"1e20").expect("1e20"),
        "100000000000000000000"
    );
    assert_eq!(jcs_canonical(b"1e21").expect("1e21"), "1e+21");
    assert_eq!(jcs_canonical(b"0.000001").expect("1e-6"), "0.000001");
    assert_eq!(jcs_canonical(b"0.0000001").expect("1e-7"), "1e-7");
    assert!(
        jcs_canonical(br#"{"a":1,"a":2}"#).is_err(),
        "duplicate JSON keys must be rejected"
    );
}

#[test]
fn a_latched_refusal_is_written_once_a_window_with_its_repeats_counted() {
    let mut latches = Unverified::default();
    let mut said = |now: u64| latches.latch(now, "okta:alice refused".to_owned());
    assert_eq!(said(100).as_deref(), Some("okta:alice refused"));
    assert_eq!(said(101), None);
    let next = said(100 + UNVERIFIED_SECS);
    assert_eq!(next.as_deref(), Some("okta:alice refused;suppressed=1"));
    let owed = latches.owed(100 + UNVERIFIED_SECS, true);
    assert_eq!(owed, Vec::<String>::new());
}
