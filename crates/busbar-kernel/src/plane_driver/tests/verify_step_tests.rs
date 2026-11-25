// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE VERIFY STEP: one judgement for every routed destination, whichever plane routes it. The
//! instance names below are opaque words; core reads no plane from them.

use std::collections::HashMap;
use std::sync::Arc;

use super::*;
use crate::auth::login_limits::node::AuditGate;
use crate::trust::book::{Effect, Ruling, Sight, TrustBook};
use crate::trust::reverify::Policy;
use crate::trust::section::{DeclaredPin, TrustEntry};
use crate::upstreams::{UpstreamDef, UpstreamTls, Upstreams};

/// A registration whose plane declares trust keys: `fingerprint` is its declared pin, `items` its
/// configured item approvals.
fn entry(fingerprint: Option<&str>, items: &[(&str, &str)]) -> TrustEntry {
    TrustEntry {
        pin: fingerprint.map(|f| DeclaredPin {
            mechanism: "fingerprint".into(),
            root: false,
            peer_key: false,
            key: None,
            fingerprint: Some(f.into()),
        }),
        policy: Policy {
            ttl_ms: 0,
            recovery_backoff_ms: 0,
        },
        approved: items
            .iter()
            .map(|(item, at)| ((*item).to_owned(), (*at).to_owned()))
            .collect(),
    }
}

fn book(instance: &str, entries: Vec<(&str, TrustEntry)>) -> TrustBook {
    let book = TrustBook::default();
    let instance: Arc<str> = Arc::from(instance);
    book.admit(
        &instance,
        entries.into_iter().map(|(name, e)| (name.to_owned(), e)),
        [],
    );
    book
}

struct Table(HashMap<String, Arc<UpstreamDef>>);

impl Upstreams for Table {
    fn get(&self, name: &str) -> Option<Arc<UpstreamDef>> {
        self.0.get(name).cloned()
    }
}

/// Core config naming `names` as network destinations, each with its TLS anchor written.
fn configured(names: &[&str]) -> Table {
    Table(
        names
            .iter()
            .map(|name| {
                let def = UpstreamDef {
                    name: (*name).into(),
                    resource: None,
                    allow_private: false,
                    insecure_transport: None,
                    url: Some(format!("https://{name}.example/").into()),
                    command: None,
                    tls: UpstreamTls {
                        pin_spki: vec![[7; 32]],
                        client_identity: None,
                        trust: None,
                    },
                    auth: None,
                };
                ((*name).to_owned(), Arc::new(def))
            })
            .collect(),
    )
}

/// The operator approves `counterparty` of `alpha` at its first sighting, `sha256:seen`.
fn approve(book: &TrustBook, counterparty: &str) {
    assert_eq!(
        book.sight("alpha", counterparty, "sha256:seen", 1),
        Ok((Sight::New, Effect::None)),
        "a declared counterparty is sighted before any approval"
    );
    book.decide("alpha", counterparty, None, Ruling::Approve, None)
        .expect("the operator approves what was sighted");
}

fn run(
    book: &TrustBook,
    upstreams: &Table,
    plane: &str,
    subject: &str,
    flags: u32,
) -> (Result<Origin, Unverified>, Vec<String>) {
    let audit = TrustAudit::recording();
    let verdict = verify(book, upstreams, &audit, plane, subject, flags);
    (verdict, audit.actions())
}

#[test]
fn verify_step_a_configured_destination_is_approved_with_origin_config_on_every_plane() {
    let upstreams = configured(&["up"]);
    for plane in ["alpha", "beta", "gamma", "delta", "epsilon"] {
        let empty = book(plane, Vec::new());
        assert_eq!(
            run(&empty, &upstreams, plane, "up", 0),
            (Ok(Origin::Config), Vec::new()),
            "plane instance `{plane}`"
        );
    }
}

#[test]
fn verify_step_a_destination_no_record_names_is_refused_alike_on_every_plane() {
    let upstreams = configured(&["up"]);
    for plane in ["alpha", "beta", "gamma", "delta", "epsilon"] {
        let empty = book(plane, Vec::new());
        let (verdict, audited) = run(&empty, &upstreams, plane, "elsewhere", 0);
        assert_eq!(verdict, Err(Unverified::Unregistered), "`{plane}`");
        assert_eq!(verdict.map_err(Unverified::code), Err(R_NOT_TRUSTED));
        assert_eq!(audited, vec![AUDIT_DESTINATION_UNVERIFIED.to_owned()]);
    }
}

#[test]
fn verify_step_the_book_outranks_config_for_a_subject_it_holds() {
    let upstreams = configured(&["up"]);
    let held = book("alpha", vec![("up", entry(None, &[]))]);
    let (verdict, audited) = run(&held, &upstreams, "alpha", "up", 0);
    assert_eq!(
        verdict,
        Err(Unverified::Distrusted(Distrust::Unsighted)),
        "a configured registration never outranks a missing operator approval"
    );
    assert_eq!(audited, vec![AUDIT_DESTINATION_UNVERIFIED.to_owned()]);
    assert_eq!(
        verdict.map_err(Unverified::distrust),
        Err(DISTRUST_UNSIGHTED),
        "origin config approves the destination only, never the checked plane's approval"
    );

    approve(&held, "up");
    assert_eq!(
        run(&held, &upstreams, "alpha", "up", 0),
        (Ok(Origin::Approved), Vec::new())
    );
}

#[test]
fn verify_step_a_book_held_subject_needs_no_config_entry_once_approved() {
    let held = book("alpha", vec![("cp", entry(None, &[]))]);
    approve(&held, "cp");
    assert_eq!(
        run(&held, &configured(&[]), "alpha", "cp", 0).0,
        Ok(Origin::Approved)
    );
}

#[test]
fn verify_step_a_pending_declared_pin_is_refused_until_the_operator_approves() {
    let held = book("alpha", vec![("cp", entry(Some("sha256:fp"), &[]))]);
    assert_eq!(
        run(&held, &configured(&["cp"]), "alpha", "cp", 0).0,
        Err(Unverified::Distrusted(Distrust::NotApproved))
    );
}

#[test]
fn verify_step_a_quarantined_destination_is_refused() {
    let held = book("alpha", vec![("cp", entry(None, &[]))]);
    approve(&held, "cp");
    assert_eq!(
        held.sight("alpha", "cp", "sha256:moved", 2),
        Ok((Sight::Drifted, Effect::Demote)),
        "the catalogue moved from its approval"
    );
    let (verdict, audited) = run(&held, &configured(&["cp"]), "alpha", "cp", 0);
    assert_eq!(verdict, Err(Unverified::Distrusted(Distrust::Quarantined)));
    assert_eq!(audited, vec![AUDIT_DESTINATION_UNVERIFIED.to_owned()]);
}

#[test]
fn verify_step_an_item_approval_verifies_the_destination_and_its_revocation_does_not() {
    let held = book("alpha", vec![("cp", entry(None, &[("t", "sha256:at")]))]);
    assert_eq!(
        run(&held, &configured(&[]), "alpha", "cp", 0).0,
        Ok(Origin::Approved)
    );

    held.decide("alpha", "cp", Some("t"), Ruling::Revoke, None)
        .expect("the operator revokes the item");
    assert_eq!(
        run(&held, &configured(&[]), "alpha", "cp", 0).0,
        Err(Unverified::Distrusted(Distrust::Unsighted))
    );
}

#[test]
fn verify_step_a_sighting_probe_reaches_an_unapproved_counterparty_and_nothing_else_does() {
    let held = book("alpha", vec![("cp", entry(None, &[]))]);
    assert_eq!(
        run(&held, &configured(&[]), "alpha", "cp", TGT_SIGHT),
        (Ok(Origin::Sighting), Vec::new())
    );
    assert_eq!(
        run(&held, &configured(&[]), "alpha", "cp", 0).0,
        Err(Unverified::Distrusted(Distrust::Unsighted))
    );
    assert_eq!(
        run(&held, &configured(&[]), "alpha", "nobody", TGT_SIGHT).0,
        Err(Unverified::Unregistered),
        "a sighting is no way to reach a destination nobody registered"
    );
}

std::thread_local! {
    /// The `destination_unverified` rows this test's thread wrote, as their resources.
    static ROWS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A row sink for `off_path::plane_verify_step::unverified_into`: records the row's resource.
fn row(resource: &str) {
    ROWS.with(|rows| rows.borrow_mut().push(resource.to_owned()));
}

/// The rows written since the last call, taken.
fn rows() -> Vec<String> {
    ROWS.with(std::cell::RefCell::take)
}

/// 2A-sec a1: a refusal of a subject no record names (`Unregistered`, whose subject is whatever the
/// request named) is the log line only, never a durable row: never-dropped rows of caller text would
/// be unbounded, and a full outbox refuses traffic. A subject the trust book holds and distrusts
/// gets its row.
#[test]
fn verify_step_only_a_subject_the_book_holds_gets_a_durable_refusal_row() {
    use crate::off_path::plane_verify_step::unverified_into;
    let gate = std::sync::Mutex::new(AuditGate::default());
    rows();
    for n in 0..100 {
        unverified_into(
            &gate,
            row,
            "alpha",
            &format!("caller-text-{n}"),
            Unverified::Unregistered,
            1000,
        );
    }
    assert_eq!(
        rows(),
        Vec::<String>::new(),
        "an unregistered subject is caller text: no durable row"
    );
    unverified_into(
        &gate,
        row,
        "alpha",
        "cp",
        Unverified::Distrusted(Distrust::Unsighted),
        1000,
    );
    assert_eq!(
        rows(),
        vec!["plane=alpha destination=cp why=unsighted".to_owned()],
        "a subject the trust book holds and distrusts is written"
    );
}

/// The held-back repeats a row of `resource` carries (`;suppressed=<n>`), 0 when none.
fn suppressed(resource: &str) -> u64 {
    resource
        .rsplit_once(";suppressed=")
        .map_or(0, |(_, n)| n.parse().expect("a count"))
}

/// 2A-sec a2: the row is latched as the login audit gate latches its rows: one row per
/// (plane, destination, why) per window, and the repeats it held back ride on the key's next row.
#[test]
fn verify_step_a_repeated_refusal_is_one_row_per_window_with_its_repeat_count() {
    use crate::off_path::plane_verify_step::unverified_into;
    let gate = std::sync::Mutex::new(AuditGate::default());
    rows();
    let unsighted = Unverified::Distrusted(Distrust::Unsighted);
    for now in 1000..1005 {
        unverified_into(&gate, row, "alpha", "cp", unsighted, now);
    }
    let quarantined = Unverified::Distrusted(Distrust::Quarantined);
    unverified_into(&gate, row, "alpha", "cp", quarantined, 1001);
    unverified_into(&gate, row, "beta", "cp", unsighted, 1001);
    unverified_into(&gate, row, "alpha", "other", unsighted, 1002);
    assert_eq!(
        rows(),
        vec![
            "plane=alpha destination=cp why=unsighted".to_owned(),
            "plane=alpha destination=cp why=quarantined".to_owned(),
            "plane=beta destination=cp why=unsighted".to_owned(),
            "plane=alpha destination=other why=unsighted".to_owned(),
        ],
        "one row per (plane, destination, why) per window: the four repeats are held back"
    );
    unverified_into(&gate, row, "alpha", "cp", unsighted, 1080);
    assert_eq!(
        rows(),
        vec!["plane=alpha destination=cp why=unsighted;suppressed=4".to_owned()],
        "the key's next window writes its row with the repeats it held back"
    );
}

/// 2A-sec a2: a flood of refusals is bounded by the gate's per-minute budget, and nothing goes
/// silent: the sweep (and the shutdown write) writes every held-back repeat as a count, so the
/// rows and the counts add up to the refusals.
#[test]
fn verify_step_a_refusal_flood_is_bounded_and_every_held_back_refusal_is_counted() {
    use crate::off_path::plane_verify_step::{unverified_into, write_owed_into};
    let gate = std::sync::Mutex::new(AuditGate::default());
    rows();
    let not_approved = Unverified::Distrusted(Distrust::NotApproved);
    for n in 0..1000 {
        let subject = format!("held-{}", n % 100);
        unverified_into(&gate, row, "alpha", &subject, not_approved, 1000);
    }
    let written = rows();
    assert!(
        written.len() <= 60,
        "a flood writes at most the gate's per-minute budget of rows, not {}",
        written.len()
    );
    write_owed_into(&gate, row, u64::MAX);
    let owed = rows();
    let refusals = written.len() as u64
        + written.iter().map(|r| suppressed(r)).sum::<u64>()
        + owed.iter().map(|r| suppressed(r)).sum::<u64>();
    assert_eq!(
        refusals, 1000,
        "rows written and the counts add up to the refusals: {written:?} {owed:?}"
    );
    assert!(
        owed.contains(&"plane=alpha destination=held-0 why=not_approved;suppressed=9".to_owned()),
        "a latched destination's repeats are written as its count: {owed:?}"
    );
    assert!(
        owed.contains(&"plane=alpha why=not_approved;suppressed=400".to_owned()),
        "destinations past the budget are counted under their (plane, why): {owed:?}"
    );
    write_owed_into(&gate, row, u64::MAX);
    assert_eq!(rows(), Vec::<String>::new(), "a count is written once");
}
