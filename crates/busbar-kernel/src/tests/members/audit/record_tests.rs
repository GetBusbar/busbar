// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::caps::Pass;
use busbar_contract::caps::{
    Audit as AuditStep, KernelSeal, Origin, OriginKind, Outcome, ReasonCode, StepName, UnitKey,
};
use busbar_contract::json;

use busbar_kernel_audit::record::{
    Audit, AuditBreakKind, AuditChain, AuditInputs, Controls, FinishClass, HookApplied, HookHead,
    OpClassId, OutcomeFacts, QuantitySource, Subject, Usage, UsageLine, What,
};

fn origin() -> Origin {
    Origin::seal(&KernelSeal::acquire_for_kernel(), OriginKind::Client)
}

fn inputs(unit: u64) -> AuditInputs {
    AuditInputs {
        subject: Subject::principal(&format!("pseudonym-{unit}")),
        what: What {
            unit_key: UnitKey::new(unit),
            incarnation: 0,
            op_class: OpClassId::new("chat.completion"),
            destination: Some("upstream-a".into()),
            parent: None,
            pre_hook_head: Some("hook-head-before".into()),
            post_hook_head: Some("hook-head-after".into()),
        },
        wall: 1_700_000_000 + unit,
        mono: unit * 1_000,
        origin: origin(),
        outcome: OutcomeFacts {
            unit_end: Outcome::Completed,
            step: None,
            finish: FinishClass::Complete,
            hook_failed: false,
            emission_delta: 0,
            stale_policy: false,
        },
        usage: Usage {
            lines: vec![UsageLine {
                class: busbar_contract::caps::MeterClassId::new("tokens_out"),
                quantity: 120u64.into(),
                source: QuantitySource::Locator {
                    direction: busbar_contract::ids::ClassDirection::Response,
                    ptr: busbar_contract::caps::LocatorPtr::new("/usage/output_tokens"),
                },
                estimated: false,
            }],
            tier_bp: 9_000,
            fee_count: 1,
            rate_card_version: Some([3; 20]),
            bucket_chain_ref: "chain:free>paid".into(),
        },
        controls: Controls {
            hold_ref: Some("hold-1".into()),
            settle_ref: Some("settle-1".into()),
            slice_ref: Some("slice-1".into()),
            lease_ref: Some("lease-1".into()),
            lease_epoch: 4,
            policy_epoch: 7,
            hooks_applied: vec![HookApplied {
                hook: "compress".into(),
                head: HookHead::Modify,
                failed: false,
            }],
            replayed: false,
            children: vec![UnitKey::new(unit + 1000)],
        },
        correlation_label: Some("customer-order-99".into()),
        unit: busbar_kernel_audit::UnitFacts::default(),
    }
}

/// A record with every payload populated, as this build seals it: a link line.
fn populated_record() -> busbar_kernel_audit::record::AuditRecord {
    let mut chain = AuditChain::new().sealing_as(POPULATED_NODE);
    let mut with_payloads = inputs(1);
    with_payloads.outcome.unit_end = Outcome::Refused(StepName::Admit, ReasonCode::OverBudget);
    with_payloads.outcome.step = Some(StepName::Admit);
    with_payloads.outcome.finish = FinishClass::Error;
    with_payloads.what.incarnation = 3;
    chain.seal(
        with_payloads,
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    )
}

const POPULATED_NODE: u64 = 9;

#[test]
fn a_record_names_the_node_that_sealed_it_in_its_digest_and_its_range_read() {
    let seal = |node: u64| {
        let mut chain = AuditChain::new().sealing_as(node);
        let record = chain.seal(inputs(1), &Pass::<AuditStep>::mint(&crate::seal::acquire()));
        (chain, record)
    };
    let ((chain_a, a), (_, b)) = (seal(11), seal(12));
    assert_eq!((a.node, b.node), (11, 12));
    assert_eq!(chain_a.node(), 11);
    assert_eq!(a.mono, b.mono);
    assert_ne!(a.hash, b.hash, "the sealing node is not in the digest");
    assert!(AuditChain::verify_chain(std::slice::from_ref(&a)).is_ok());

    let mut relabelled = a.clone();
    relabelled.node = 12;
    assert_eq!(
        AuditChain::verify_chain(std::slice::from_ref(&relabelled)).map_err(|b| b.kind),
        Err(AuditBreakKind::DigestMismatch),
        "a record relabelled to another node still verifies"
    );

    let raw = busbar_kernel_audit::expose::range_body(std::slice::from_ref(&a), 1, 1);
    assert!(
        raw.contains("\"mono\":\"1000\",\"node\":\"11\","),
        "the range read does not publish the node, as its decimal text, straight after mono: {raw}"
    );
    let body: json::Value = json::parse_value(raw.as_bytes()).expect("a published body is JSON");
    assert_eq!(body["records"][0]["node"], json::json!("11"));
}

#[test]
fn two_boots_minting_the_same_unit_key_seal_distinct_verified_records() {
    let seal = |incarnation: u64| {
        let mut chain = AuditChain::new();
        let mut i = inputs(1);
        i.what.incarnation = incarnation;
        chain.seal(i, &Pass::<AuditStep>::mint(&crate::seal::acquire()))
    };
    let (first, second) = (seal(1), seal(2));
    assert_eq!(first.what.unit_key, second.what.unit_key);
    assert_ne!(first.hash, second.hash, "the boot is not in the digest");
    assert!(AuditChain::verify_chain(std::slice::from_ref(&first)).is_ok());
    assert!(AuditChain::verify_chain(std::slice::from_ref(&second)).is_ok());
    let mut swapped = first.clone();
    swapped.what.incarnation = 2;
    assert_eq!(
        AuditChain::verify_chain(std::slice::from_ref(&swapped)).map_err(|b| b.kind),
        Err(AuditBreakKind::DigestMismatch),
        "a record relabelled to another boot still verifies"
    );
}

#[test]
fn a_record_links_to_the_one_before_it_and_the_run_verifies() {
    let mut chain = AuditChain::new();
    let records: Vec<_> = (1..=4)
        .map(|i| chain.seal(inputs(i), &Pass::<AuditStep>::mint(&crate::seal::acquire())))
        .collect();
    assert_eq!(records[0].prev_hash, "");
    for pair in records.windows(2) {
        assert_eq!(pair[1].prev_hash, pair[0].hash);
    }
    assert!(AuditChain::verify_chain(&records).is_ok());
    assert_eq!(chain.head(), records[3].hash);
    assert_eq!(chain.sealed(), 4);
}

#[test]
fn the_correlation_label_is_hashed_and_the_label_itself_is_gone() {
    let mut chain = AuditChain::new();
    let record = chain.seal(inputs(1), &Pass::<AuditStep>::mint(&crate::seal::acquire()));
    let hash = record.correlation_hash.clone().unwrap();
    assert_eq!(
        hash,
        busbar_kernel_audit::digest::sha256_hex(b"customer-order-99"),
        "the record carries the digest of the label"
    );

    let rendered = format!("{record:?}");
    assert!(
        !rendered.contains("customer-order-99"),
        "the correlation label reached the record: {rendered}"
    );
}

#[test]
fn a_record_with_no_correlation_label_carries_no_hash() {
    let mut chain = AuditChain::new();
    let mut without = inputs(1);
    without.correlation_label = None;
    let record = chain.seal(without, &Pass::<AuditStep>::mint(&crate::seal::acquire()));
    assert!(record.correlation_hash.is_none());
}

#[test]
fn editing_any_recorded_fact_is_caught() {
    let mut chain = AuditChain::new();
    let mut records: Vec<_> = (1..=3)
        .map(|i| chain.seal(inputs(i), &Pass::<AuditStep>::mint(&crate::seal::acquire())))
        .collect();

    let edits: Vec<(&str, Edit)> = vec![
        ("the tier", |r| r.usage.tier_bp += 1),
        ("the fee count", |r| r.usage.fee_count += 1),
        ("a quantity", |r| {
            r.usage.lines[0].quantity = r.usage.lines[0]
                .quantity
                .checked_add(busbar_contract::Count::ONE)
                .unwrap()
        }),
        ("a quantity's source", |r| {
            r.usage.lines[0].source = QuantitySource::KernelBytes { divisor: 4 }
        }),
        ("the estimated mark", |r| r.usage.lines[0].estimated = true),
        ("the card version", |r| {
            r.usage.rate_card_version.as_mut().unwrap()[19] ^= 1
        }),
        ("the bucket chain", |r| {
            r.usage.bucket_chain_ref = "chain:other".into()
        }),
        ("the subject", |r| {
            r.subject = Subject::PrincipalId("somebody-else".into())
        }),
        ("the destination", |r| {
            r.what.destination = Some("upstream-b".into())
        }),
        ("the operation class", |r| {
            r.what.op_class = OpClassId::new("something.else")
        }),
        ("the finish class", |r| {
            r.outcome.finish = FinishClass::Error
        }),
        ("the outcome", |r| {
            r.outcome.unit_end = Outcome::Failed(StepName::Route, ReasonCode::OverBudget)
        }),
        ("the hook-failed mark", |r| r.outcome.hook_failed = true),
        ("the emission delta", |r| r.outcome.emission_delta -= 5),
        ("the stale-policy mark", |r| r.outcome.stale_policy = true),
        ("the hold reference", |r| {
            r.controls.hold_ref = Some("hold-2".into())
        }),
        ("the lease epoch", |r| r.controls.lease_epoch += 1),
        ("the policy epoch", |r| r.controls.policy_epoch += 1),
        ("a hook's name", |r| {
            r.controls.hooks_applied[0].hook = "decompress".into()
        }),
        ("a hook's head", |r| {
            r.controls.hooks_applied[0].head = HookHead::Veto
        }),
        ("whether a hook failed", |r| {
            r.controls.hooks_applied[0].failed = true
        }),
        ("the replay mark", |r| r.controls.replayed = true),
        ("the wall clock", |r| r.wall += 1),
        ("the correlation hash", |r| {
            r.correlation_hash = Some("something".into())
        }),
    ];

    for (what, edit) in edits {
        let mut edited = records.clone();
        edit(&mut edited[1]);
        let brk = AuditChain::verify_chain(&edited)
            .err()
            .unwrap_or_else(|| panic!("editing {what} went undetected"));
        assert_eq!(brk.kind, AuditBreakKind::DigestMismatch, "editing {what}");
        assert_eq!(brk.at_index, 2);
    }

    records.remove(1);
    let brk = AuditChain::verify_chain(&records).unwrap_err();
    assert_eq!(brk.kind, AuditBreakKind::LinkMismatch);
}

#[test]
fn two_nodes_do_not_digest_the_same() {
    let mut chain = AuditChain::new();
    let mut a = inputs(1);
    a.subject = Subject::Node(1);
    let first = chain.seal(a, &Pass::<AuditStep>::mint(&crate::seal::acquire()));
    let mut chain = AuditChain::new();
    let mut b = inputs(1);
    b.subject = Subject::Node(2);
    let second = chain.seal(b, &Pass::<AuditStep>::mint(&crate::seal::acquire()));
    assert_ne!(first.hash, second.hash);
}

#[test]
fn a_plane_contributes_exactly_two_identifiers() {
    let mut chain = AuditChain::new();
    let mut other_plane = inputs(1);
    other_plane.what.op_class = OpClassId::new("tool.call");
    other_plane.outcome.finish = FinishClass::TurnComplete;
    let record = chain.seal(
        other_plane,
        &Pass::<AuditStep>::mint(&crate::seal::acquire()),
    );

    assert_eq!(record.what.op_class.as_str(), "tool.call");
    assert_eq!(record.outcome.finish, FinishClass::TurnComplete);
    assert_eq!(record.recipe, busbar_kernel_audit::recipe::Recipe::V8);
    assert!(record.controls.hold_ref.is_some());
}

#[test]
fn a_chain_resumed_from_a_persisted_tail_continues_it() {
    let mut chain = AuditChain::new();
    let first: Vec<_> = (1..=2)
        .map(|i| chain.seal(inputs(i), &Pass::<AuditStep>::mint(&crate::seal::acquire())))
        .collect();

    let mut resumed = AuditChain::resume(&first);
    let third = resumed.seal(inputs(3), &Pass::<AuditStep>::mint(&crate::seal::acquire()));
    assert_eq!(third.prev_hash, first[1].hash);

    let mut all = first;
    all.push(third);
    assert!(AuditChain::verify_chain(&all).is_ok());
}

#[test]
fn a_record_carries_its_position_and_the_position_is_digested() {
    let mut chain = AuditChain::new();
    let records: Vec<_> = (1..=3)
        .map(|i| chain.seal(inputs(i), &Pass::<AuditStep>::mint(&crate::seal::acquire())))
        .collect();
    assert_eq!(
        records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );

    let mut renumbered = records.clone();
    renumbered[1].seq = 7;
    assert_eq!(
        AuditChain::verify_chain(&renumbered).unwrap_err().kind,
        AuditBreakKind::SequenceMismatch {
            expected: 2,
            found: 7
        }
    );
    assert_ne!(
        AuditChain::digest_of(&renumbered[1]),
        renumbered[1].hash,
        "the position is inside the digest"
    );
}

#[test]
fn a_run_missing_its_oldest_records_does_not_verify_against_the_genesis() {
    let mut chain = AuditChain::new();
    let records: Vec<_> = (1..=4)
        .map(|i| chain.seal(inputs(i), &Pass::<AuditStep>::mint(&crate::seal::acquire())))
        .collect();

    let brk = AuditChain::verify_chain(&records[1..]).unwrap_err();
    assert_eq!(brk.kind, AuditBreakKind::LinkMismatch);
    assert_eq!(
        brk.at_index, 1,
        "the break is at the record that should be the genesis"
    );

    assert!(AuditChain::verify_window(&records[1..]).is_ok());
}

#[test]
fn a_window_verifies_a_contiguous_middle_run_and_not_a_gapped_one() {
    let mut chain = AuditChain::new();
    let records: Vec<_> = (1..=6)
        .map(|i| chain.seal(inputs(i), &Pass::<AuditStep>::mint(&crate::seal::acquire())))
        .collect();

    assert!(AuditChain::verify_window(&records[2..5]).is_ok());

    let mut gapped = records[2..5].to_vec();
    gapped.remove(1);
    let brk = AuditChain::verify_window(&gapped).unwrap_err();
    assert_eq!(brk.kind, AuditBreakKind::LinkMismatch);
}

#[test]
fn an_empty_run_verifies_and_the_limit_is_deliberate() {
    assert!(AuditChain::verify_chain(&[]).is_ok());
}

type Edit = fn(&mut busbar_kernel_audit::record::AuditRecord);

#[path = "break_reporting_tests.rs"]
mod break_reporting_tests;

#[test]
fn v5_key_presence_and_every_key_byte_survive_seal_journal_and_publication() {
    use busbar_kernel_audit::{
        journal::{from_journal_body, journal_body},
        Recipe,
    };
    let mut hashes = std::collections::BTreeSet::new();
    for key in [
        None,
        Some([0; 20]),
        Some([3; 20]),
        Some({
            let mut key = [3; 20];
            key[8] = 4;
            key
        }),
        Some({
            let mut key = [3; 20];
            key[19] = 4;
            key
        }),
    ] {
        let mut input = inputs(1);
        input.usage.rate_card_version = key;
        let mut chain = AuditChain::new();
        let record = chain.seal(input, &Pass::<AuditStep>::mint(&crate::seal::acquire()));
        assert_eq!(record.recipe, Recipe::V8);
        assert!(
            hashes.insert(record.hash.clone()),
            "None, zero, writer and counter must differ"
        );
        let body = journal_body(&record).unwrap();
        let back = from_journal_body(&body, &declared_for_keyed_audit)
            .unwrap()
            .unwrap();
        assert_eq!(back, record);
        let exposed: json::Value =
            json::parse_value(busbar_kernel_audit::expose::range_body(&[record], 1, 1).as_bytes())
                .unwrap();
        assert_eq!(
            exposed["records"][0]["rate_card_key_present"],
            if key.is_some() { "1" } else { "0" }
        );
        let hex = key
            .map(|key| {
                key.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            })
            .unwrap_or_default();
        assert_eq!(exposed["records"][0]["rate_card_version"], hex);
    }
}

#[test]
fn v5_journal_rejects_wrong_key_lengths_presence_tags_and_trailing_bytes() {
    use busbar_kernel_audit::journal::{from_journal_body, head_from_journal_body, journal_body};
    let mut input = inputs(1);
    input.usage.rate_card_version = Some([0xa5; 20]);
    let record = AuditChain::new().seal(input, &Pass::<AuditStep>::mint(&crate::seal::acquire()));
    let body = journal_body(&record).unwrap();
    let key_at = body.windows(20).position(|w| w == [0xa5; 20]).unwrap();
    for len in [0_usize, 19, 21] {
        let mut bad = body[..key_at - 4].to_vec();
        bad.extend_from_slice(&(len as u32).to_be_bytes());
        bad.extend(std::iter::repeat_n(0xa5, len));
        bad.extend_from_slice(&body[key_at + 20..]);
        assert!(from_journal_body(&bad, &declared_for_keyed_audit).is_err());
    }
    let mut bad = body.clone();
    bad[key_at - 12..key_at - 4].copy_from_slice(&2_u64.to_be_bytes());
    assert!(from_journal_body(&bad, &declared_for_keyed_audit).is_err());
    let mut bad = body.clone();
    bad.push(0);
    assert!(from_journal_body(&bad, &declared_for_keyed_audit).is_err());
    // FORMATS2: the link line under another link recipe (its recipe text edited) is refused.
    let recipe_end = 4 + "audit.link_line.v1".len() + 4 + busbar_kernel_audit::LINK_RECIPE.len();
    let mut bad = body;
    bad[recipe_end - 1] = b'2';
    assert!(head_from_journal_body(&bad).is_err());
    assert!(from_journal_body(&bad, &declared_for_keyed_audit).is_err());
}

fn declared_for_keyed_audit(name: &str) -> Option<busbar_contract::ids::MeterClassId> {
    match name {
        "tokens_out" => Some(busbar_contract::ids::MeterClassId::new("tokens_out")),
        "tokens_in" => Some(busbar_contract::ids::MeterClassId::new("tokens_in")),
        _ => None,
    }
}

/// One hook row of [`hooked_record`].
fn hook(name: &'static str, head: HookHead, failed: bool) -> HookApplied {
    HookApplied {
        hook: name.into(),
        head,
        failed,
    }
}

/// [`populated_record`] with three hook rows: what a record with hooks stores.
fn hooked_record() -> busbar_kernel_audit::record::AuditRecord {
    let mut record = populated_record();
    record.controls.hooks_applied = vec![
        hook("compress", HookHead::Modify, false),
        hook("guard", HookHead::Veto, false),
        hook("ranker", HookHead::Pass, true),
    ];
    record.hash = AuditChain::digest_of(&record);
    record
}

/// FORMATS2 (designer 1A-switch (a)): the frozen bytes and digest this test pinned were a `v4`
/// record's, a recipe no build reads now; what a record with hooks stores still round-trips, each
/// hook row's name, head and failure intact.
#[test]
fn a_record_with_hooks_round_trips_its_hook_rows() {
    let record = hooked_record();
    let body = busbar_kernel_audit::journal_body(&record).expect("the body fits");
    assert!(
        AuditChain::verify_chain(std::slice::from_ref(&record)).is_ok(),
        "a record with hooks verifies"
    );
    let declared = |name: &str| {
        (name == "tokens_out").then(|| busbar_contract::caps::MeterClassId::new("tokens_out"))
    };
    let back = busbar_kernel_audit::from_journal_body(&body, &declared)
        .expect("the body decodes")
        .expect("the body is an audit record");
    let rows: Vec<(&str, HookHead, bool)> = back
        .controls
        .hooks_applied
        .iter()
        .map(|row| (&*row.hook, row.head, row.failed))
        .collect();
    assert_eq!(
        rows,
        [
            ("compress", HookHead::Modify, false),
            ("guard", HookHead::Veto, false),
            ("ranker", HookHead::Pass, true),
        ]
    );
}
