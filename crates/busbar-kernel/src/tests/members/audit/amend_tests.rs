// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::caps::Pass;
use busbar_contract::{
    caps::{Audit as AuditStep, KernelSeal},
    count::Count,
};

use busbar_kernel_audit::amend::{
    content_access, Adjust, AmendBody, AmendChain, AmendClass, AmendJournal, ClassCounts, Reader,
    AMENDMENTS_RETAINED,
};
use busbar_kernel_audit::record::{AuditBreakKind, OpClassId, Subject};

#[test]
fn the_default_amend_chain_is_the_new_one_because_a_derived_default_starts_at_zero() {
    let made = AmendChain::new();
    let defaulted = AmendChain::default();
    assert_eq!(made.next_seq(), 1);
    assert_eq!(defaulted.next_seq(), made.next_seq());
    assert_eq!(defaulted.head(), made.head());
}

#[test]
fn the_default_audit_chain_is_the_new_one() {
    let made = busbar_kernel_audit::record::AuditChain::new();
    let defaulted = busbar_kernel_audit::record::AuditChain::default();
    assert_eq!(made.next_seq(), 1);
    assert_eq!(defaulted.next_seq(), made.next_seq());
    assert_eq!(defaulted.head(), made.head());
}

fn an_access() -> AmendBody {
    content_access(
        Reader::Hook,
        "compress",
        Subject::PrincipalId("pseudonym-1".into()),
        OpClassId::new("chat.completion"),
        vec!["messages".into(), "system".into()],
        1_700_000_000,
    )
}

#[allow(clippy::unnecessary_wraps)]
fn correction(
    amends: &str,
    subject: Subject,
    lane: &str,
    rate_card_epoch_ms: u64,
    was: ClassCounts,
    now: ClassCounts,
    authorised_by: &str,
    reason: &str,
    wall: u64,
) -> Result<AmendBody, std::convert::Infallible> {
    Ok(AmendBody::Adjust(Adjust {
        amends_hash: amends.to_string(),
        subject,
        lane: lane.to_string(),
        rate_card_epoch_ms,
        was,
        now,
        authorised_by: authorised_by.to_string(),
        reason: reason.to_string(),
        wall,
        member_group: None,
    }))
}

fn counts(pairs: &[(&str, i128)]) -> ClassCounts {
    pairs
        .iter()
        .map(|(class, n)| ((*class).to_string(), Count::from_integer(*n).unwrap()))
        .collect()
}

fn one_count(amends: &str, subject: Subject, was: i128, now: i128) -> AmendBody {
    correction(
        amends,
        subject,
        "gpt-4o",
        1_700_000_000_000,
        counts(&[("input_tokens", was)]),
        counts(&[("input_tokens", now)]),
        "operator",
        "why",
        1,
    )
    .unwrap()
}

fn a_correction() -> AmendBody {
    correction(
        "the-entry-being-amended",
        Subject::PrincipalId("pseudonym-1".into()),
        "gpt-4o",
        1_700_000_000_000,
        counts(&[("input_tokens", 1_000), ("output_tokens", 200)]),
        counts(&[("input_tokens", 800), ("output_tokens", 200)]),
        "operator",
        "duplicate charge on a retried request",
        1_700_000_100,
    )
    .unwrap()
}

#[test]
fn an_access_records_who_read_what_and_never_what_they_read() {
    let mut chain = AmendChain::new();
    let amendment = chain.append(
        an_access(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    assert_eq!(amendment.class(), AmendClass::Access);
    match &amendment.body {
        AmendBody::Access(a) => {
            assert_eq!(a.reader, Reader::Hook);
            assert_eq!(a.name, "compress");

            assert_eq!(a.fields, vec!["messages".to_string(), "system".to_string()]);
        }
        other => panic!("expected an access, got {other:?}"),
    }
}

#[test]
fn an_export_access_is_recorded_the_same_way_a_hook_access_is() {
    let access_by = |reader| {
        content_access(
            reader,
            "siem",
            Subject::Arrival,
            OpClassId::new("chat.completion"),
            vec!["response".into()],
            1,
        )
    };
    let hook = AmendChain::new().append(
        access_by(Reader::Hook),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    let export = AmendChain::new().append(
        access_by(Reader::Export),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );

    assert_eq!(export.class(), AmendClass::Access);
    assert_eq!(export.class(), hook.class());
    assert_eq!((export.seq, &export.prev_hash), (hook.seq, &hook.prev_hash));
    match (&hook.body, &export.body) {
        (AmendBody::Access(h), AmendBody::Access(e)) => {
            assert_eq!(h.reader, Reader::Hook);
            assert_eq!(e.reader, Reader::Export);
            assert_eq!(
                (&e.name, &e.subject, &e.op_class, &e.fields, e.wall),
                (&h.name, &h.subject, &h.op_class, &h.fields, h.wall)
            );
        }
        other => panic!("expected two accesses, got {other:?}"),
    }

    assert_eq!(Reader::Hook.as_str(), "hook");
    assert_eq!(Reader::Export.as_str(), "export");

    assert_eq!(AmendChain::digest_of(&export), export.hash);
    assert_ne!(
        export.hash, hook.hash,
        "an export access sealed to the same digest as a hook access -- the chain can no longer \
         say whether content left the node or was read in-process"
    );
}

#[test]
fn a_correction_names_what_it_amends_and_why() {
    let mut chain = AmendChain::new();
    let amendment = chain.append(
        a_correction(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    assert_eq!(amendment.class(), AmendClass::Adjust);
    match &amendment.body {
        AmendBody::Adjust(a) => {
            assert_eq!(a.amends_hash, "the-entry-being-amended");
            assert!(
                !a.reason.is_empty(),
                "a correction nobody can question is not one to trust"
            );
            assert_eq!(a.authorised_by, "operator");
        }
        other => panic!("expected a correction, got {other:?}"),
    }
}

#[test]
fn the_original_figure_survives_the_correction() {
    let mut chain = AmendChain::new();
    let amendment = chain.append(
        a_correction(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    match &amendment.body {
        AmendBody::Adjust(a) => {
            assert_eq!(
                a.was,
                counts(&[("input_tokens", 1_000), ("output_tokens", 200)])
            );
            assert_eq!(
                a.now,
                counts(&[("input_tokens", 800), ("output_tokens", 200)])
            );

            assert_eq!(a.lane, "gpt-4o");
            assert_eq!(a.rate_card_epoch_ms, 1_700_000_000_000);
        }
        other => panic!("expected a correction, got {other:?}"),
    }
}

#[test]
fn accesses_and_corrections_share_one_chain_so_their_order_survives() {
    let mut chain = AmendChain::new();
    let first = chain.append(
        an_access(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    let second = chain.append(
        a_correction(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    let third = chain.append(
        an_access(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );

    assert_eq!(first.seq, 1);
    assert_eq!(second.seq, 2);
    assert_eq!(third.seq, 3);
    assert_eq!(second.prev_hash, first.hash);
    assert_eq!(third.prev_hash, second.hash);
    assert!(AmendChain::verify(&[first, second, third]).is_ok());
}

#[test]
fn editing_an_amendment_is_caught() {
    let mut chain = AmendChain::new();
    let mut run = vec![
        chain.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
        chain.append(
            a_correction(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
        chain.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
    ];
    assert!(AmendChain::verify(&run).is_ok());

    match &mut run[1].body {
        AmendBody::Adjust(a) => {
            a.now
                .insert("input_tokens".into(), Count::from_integer(801).unwrap());
        }
        other => panic!("expected a correction, got {other:?}"),
    }
    let brk = AmendChain::verify(&run).unwrap_err();
    assert_eq!(brk.kind, AuditBreakKind::DigestMismatch);
    assert_eq!(brk.at_index, 2);
}

#[test]
fn removing_an_amendment_from_the_middle_is_caught() {
    let mut chain = AmendChain::new();
    let mut run = vec![
        chain.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
        chain.append(
            a_correction(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
        chain.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
    ];
    run.remove(1);
    let brk = AmendChain::verify(&run).unwrap_err();
    assert_eq!(brk.kind, AuditBreakKind::LinkMismatch);
}

#[test]
fn a_journal_bounds_what_it_holds() {
    let mut journal = AmendJournal::new();
    journal.append(
        one_count("x", Subject::Aggregate, 10, 9),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    for _ in 0..AMENDMENTS_RETAINED {
        journal.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        );
    }
    assert_eq!(journal.recent().count(), AMENDMENTS_RETAINED);
    assert_eq!(journal.released(), 1);
    assert!(journal.verify().is_ok());
}

#[test]
fn truncating_the_head_of_an_amendment_run_is_caught() {
    let mut chain = AmendChain::new();
    let mut run = vec![
        chain.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
        chain.append(
            a_correction(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
        chain.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
    ];
    assert!(AmendChain::verify(&run).is_ok());

    run.remove(0);
    let brk = AmendChain::verify(&run).unwrap_err();
    assert_eq!(brk.kind, AuditBreakKind::LinkMismatch);
    assert_eq!(brk.at_index, 1, "the cut is reported at the run's start");
}

#[test]
fn truncating_the_tail_of_an_amendment_run_is_caught_against_the_chain_head() {
    let mut chain = AmendChain::new();
    let mut run = vec![
        chain.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
        chain.append(
            a_correction(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
        chain.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        ),
    ];
    assert!(chain.verify_to_head(&run).is_ok());

    run.pop();

    assert!(AmendChain::verify(&run).is_ok());
    let brk = chain.verify_to_head(&run).unwrap_err();
    assert_eq!(brk.kind, AuditBreakKind::LinkMismatch);
}

#[test]
fn an_empty_run_verifies_alone_and_fails_against_a_chain_that_sealed_one() {
    assert!(AmendChain::verify(&[]).is_ok());
    let mut chain = AmendChain::new();
    let _ = chain.append(
        a_correction(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    assert!(chain.verify_to_head(&[]).is_err());
}

#[test]
fn a_chain_resumed_from_a_persisted_tail_continues_it() {
    let mut chain = AmendChain::new();
    let first = chain.append(
        an_access(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    let mut resumed = AmendChain::resume(chain.head().to_string(), chain.next_seq());
    let second = resumed.append(
        a_correction(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    assert_eq!(second.seq, 2);
    assert_eq!(second.prev_hash, first.hash);
    assert!(AmendChain::verify(&[first, second]).is_ok());
}

#[test]
fn a_principal_pseudonym_that_reads_as_a_node_does_not_digest_as_one() {
    let mut one = AmendChain::new();
    let mut other = AmendChain::new();
    let as_principal = one.append(
        one_count("e", Subject::PrincipalId("7".into()), 10, 5),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    let as_node = other.append(
        one_count("e", Subject::Node(7), 10, 5),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    assert_ne!(as_principal.hash, as_node.hash);
}

#[test]
fn the_sealed_digest_of_an_amendment_is_the_frozen_hex() {
    let mut chain = AmendChain::new();
    let access = chain.append(
        an_access(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    let adjust = chain.append(
        a_correction(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    assert_eq!(
        access.hash, "2a9ac567b083d3fc25768d98445737fb2aee7a20db291930467a7abbfa83944b",
        "the amendment digest MOVED. Every stored correction now reports itself tampered. Restore \
         the encoding; do not re-capture this constant."
    );
    assert_eq!(
        // Independently derived amendment digest. The adjustment's shape changed from
        // one money figure to counts per class plus the card epoch, and at that change NO adjustment
        // had ever been sealed in production (zero production construction sites),
        // so no stored correction carries the previous encoding. The value is computed independently
        // of this crate, by hashing the length-prefixed framing of the fixture by hand
        // (`amend_digest.py`, at 6fac14e479 in busbar-kernel-audit's tests/, which also reproduces the
        // access constant above and the retired adjustment constant 56addfe3…0a2bc byte for byte).
        adjust.hash,
        "2efa76937dfebe0452c23ac8dee4a1293c9fcb2b6488dfd9ed9ae183cb9ea940",
        "the amendment digest MOVED. Every stored correction now reports itself tampered. Restore \
         the encoding; do not re-capture this constant."
    );
}

#[test]
fn a_pooled_adjustment_digests_its_pool_and_an_unscoped_one_digests_as_sealed() {
    let pooled = |pool: Option<&str>| {
        let mut body = a_correction();
        if let AmendBody::Adjust(a) = &mut body {
            a.member_group = pool.map(str::to_string);
        }
        let mut chain = AmendChain::new();
        chain.append(
            an_access(),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        );
        chain.append(body, &Pass::<AuditStep>::mint(&crate::seal::acquire()))
    };
    assert_eq!(
        pooled(None).hash,
        "2efa76937dfebe0452c23ac8dee4a1293c9fcb2b6488dfd9ed9ae183cb9ea940",
        "an unscoped adjustment digests exactly as it was sealed"
    );
    let sealed = pooled(Some("pool-a"));
    assert_eq!(
        sealed.hash, "3117c9fe26e2626ae153742164bb1b7874466e6c0f652b52ea4a35bd3bab64e7",
        "the pooled digest is the independently derived one"
    );
    assert!(
        matches!(&sealed.body, AmendBody::Adjust(a) if a.member_group.as_deref() == Some("pool-a"))
    );
}

#[test]
fn the_two_class_names_are_the_two_the_journal_knows() {
    assert_eq!(AmendClass::Access.as_str(), "access");
    assert_eq!(AmendClass::Adjust.as_str(), "adjust");
    assert_eq!(AmendClass::Access.to_string(), "access");
}

#[test]
fn an_amendment_names_the_audit_record_it_amends() {
    use busbar_contract::caps::{Origin, OriginKind, Outcome, UnitKey};
    use busbar_kernel_audit::record::{
        Audit, AuditChain, AuditInputs, Controls, FinishClass, OutcomeFacts, Usage, What,
    };

    let mut audit = AuditChain::new();
    let record = audit.seal(
        AuditInputs {
            subject: Subject::PrincipalId("p".into()),
            what: What {
                unit_key: UnitKey::new(1),
                incarnation: 0,
                op_class: OpClassId::new("chat.completion"),
                destination: None,
                parent: None,
                pre_hook_head: None,
                post_hook_head: None,
            },
            wall: 1,
            mono: 1,
            origin: Origin::seal(&KernelSeal::acquire_for_kernel(), OriginKind::Client),
            outcome: OutcomeFacts {
                unit_end: Outcome::Completed,
                step: None,
                finish: FinishClass::Complete,
                hook_failed: false,
                emission_delta: 0,
                stale_policy: false,
            },
            usage: Usage {
                lines: Vec::new(),
                tier_bp: 10_000,
                fee_count: 0,
                rate_card_version: Some([1; 20]),
                bucket_chain_ref: String::new(),
            },
            controls: Controls::default(),
            correlation_label: None,
            unit: busbar_kernel_audit::UnitFacts::default(),
        },
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );

    let mut chain = AmendChain::new();
    let amendment = chain.append(
        correction(
            &record.hash,
            Subject::PrincipalId("p".into()),
            "lane",
            1,
            counts(&[("input_tokens", 100)]),
            counts(&[("input_tokens", 0)]),
            "operator",
            "refunded in full",
            2,
        )
        .unwrap(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    match &amendment.body {
        AmendBody::Adjust(a) => assert_eq!(a.amends_hash, record.hash),
        other => panic!("expected a correction, got {other:?}"),
    }
}

#[test]
fn a_journal_rebuilt_from_its_run_reads_and_continues_as_the_one_that_sealed_it() {
    let mut sealed = AmendJournal::new();
    sealed.append(
        an_access(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    sealed.append(
        a_correction(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    let run: Vec<_> = sealed.recent().cloned().collect();

    let mut rebuilt = AmendJournal::restore(run.clone()).expect("a whole run rebuilds");
    assert_eq!(rebuilt.head(), sealed.head());
    let next = rebuilt.append(
        an_access(),
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );
    assert_eq!((next.seq, next.prev_hash.as_str()), (3, sealed.head()));
    assert_eq!(rebuilt.verify(), Ok(()));

    assert!(
        AmendJournal::restore(run[1..].to_vec()).is_err(),
        "a run that does not start at the genesis is missing amendments"
    );
}

#[test]
fn a_subject_reads_back_from_the_fields_it_is_digested_by() {
    use busbar_kernel_audit::amend::{subject_fields, subject_from_fields};
    for subject in [
        Subject::PrincipalId("pseudonym-1".into()),
        Subject::Arrival,
        Subject::Node(7),
        Subject::Aggregate,
    ] {
        let (tag, value) = subject_fields(&subject);
        assert_eq!(subject_from_fields(tag, &value), Some(subject));
    }
    assert_eq!(subject_from_fields("arrival", "x"), None);
    assert_eq!(subject_from_fields("someone", ""), None);
    assert_eq!(AmendClass::parse("adjust"), Some(AmendClass::Adjust));
    assert_eq!(Reader::parse("export"), Some(Reader::Export));
    assert_eq!(Reader::parse("nobody"), None);
}
