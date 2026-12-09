// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::{record::billing::*, *};
use busbar_contract::{
    caps::{Outcome, UnitKey},
    Count,
};
use std::collections::BTreeMap;

fn facts(attempts: u32) -> BillingFacts {
    let quantity = SelectedQuantity {
        count: 12u64.into(),
        source: UsageSource::Reported,
    };
    BillingFacts {
        revision: 9,
        request_member_group: "p\u{1f}original".into(),
        routing_generation: 3,
        era: BillingEra {
            effective_from: 17,
            entry_id: Some([1; 12]),
        },
        session_origin: SessionOrigin {
            instance: "p".into(),
            lane: "p\u{1f}".into(),
            provider: None,
        },
        logical_request: LogicalRequest::DeliveredPreparation(attempts),
        fee: LogicalFee {
            state: FeeState::Charged,
            lane: Some("p\u{1f}".into()),
            era: BillingEra {
                effective_from: 19,
                entry_id: Some([2; 12]),
            },
        },
        disposition: BillingDisposition::End,
        far_end_answered: true,
        caller_bytes_committed: true,
        final_target: Some(attempts),
        partitions: (1..=attempts)
            .map(|preparation| BillingPartition {
                scope: PartitionScope::Attempt {
                    preparation,
                    dispatch: Some(preparation),
                },
                kind: TargetKind::Lane,
                instance: "p".into(),
                lane: "p\u{1f}model".into(),
                provider: Some("configured".into()),
                selected_member_group: Some("p\u{1f}selected".into()),
                resource: None,
                transport: Some(Transport::Committed),
                finality: Finality::Complete,
                classes: BTreeMap::from([(
                    "tokens".into(),
                    BillingClass {
                        reported: Some(quantity.count),
                        floor: Some(3u64.into()),
                        estimated: Some(50u64.into()),
                        selected: Some(quantity),
                        billed: Some(quantity),
                        rate_high_water: quantity.count,
                    },
                )]),
            })
            .collect(),
    }
}
fn record(billing: PartitionedBillingV1) -> AuditRecord {
    AuditRecord {
        subject: Subject::principal("principal"),
        what: What {
            unit_key: UnitKey::new(7),
            incarnation: 8,
            op_class: OpClassId::new("test"),
            destination: Some(busbar_contract::kept::Text::fixed("p\u{1f}model")),
            parent: None,
            pre_hook_head: None,
            post_hook_head: None,
        },
        wall: 20,
        mono: 21,
        node: 22,
        origin_kind: "client",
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
            tier_bp: 10000,
            fee_count: 1,
            rate_card_version: Some([3; 20]),
            bucket_chain_ref: String::new(),
        },
        controls: Controls::default(),
        correlation_hash: None,
        unit: UnitFacts {
            billing: Some(billing),
            ..UnitFacts::at(20000)
        },
        chained_ms: 21000,
        seq: 1,
        prev_hash: String::new(),
        recipe: Recipe::V9,
        hash: String::new(),
        signature: None,
        key_id: None,
    }
}
#[test]
fn full_attempt_history_and_records_tail_roundtrip_without_a_class_registry() {
    for user in [None, Some("user".into())] {
        for labels in [vec![], vec![("label".into(), "value".into())]] {
            let mut line = record(PartitionedBillingV1::new(facts(6)).unwrap());
            line.unit.records = RecordFacts {
                user: user.clone(),
                labels,
            };
            line.hash = digest_record(&line);
            let bytes = journal_body(&line).unwrap();
            assert_eq!(
                from_journal_body(&bytes, &|_| None).unwrap(),
                Some(line.clone())
            );
            assert_eq!(
                line.unit.billing.as_ref().unwrap().facts().partitions.len(),
                6
            );
            assert_eq!(line.recipe.name(), "busbar.audit.billing_link.v1");
            let json = expose::range_body(&[line], 1, 1);
            assert!(json.contains("\"billing_partitions_count\":\"6\""));
            assert!(json.contains("\"labels_count\""));
        }
    }
}
#[test]
fn known_zero_and_unknown_are_distinct_and_sources_change_the_fingerprint() {
    let original = facts(1);
    let mut zero = original.clone();
    let class = zero.partitions[0].classes.get_mut("tokens").unwrap();
    class.reported = Some(Count::ZERO);
    class.selected = Some(SelectedQuantity {
        count: Count::ZERO,
        source: UsageSource::Reported,
    });
    class.billed = class.selected;
    let known = record(PartitionedBillingV1::new(zero.clone()).unwrap());
    let class = zero.partitions[0].classes.get_mut("tokens").unwrap();
    class.reported = None;
    class.floor = None;
    class.estimated = None;
    class.selected = None;
    class.billed = None;
    zero.partitions[0].finality = Finality::Unknown;
    let unknown = record(PartitionedBillingV1::new(zero).unwrap());
    assert_ne!(digest_record(&known), digest_record(&unknown));
    assert_ne!(
        digest_record(&known),
        digest_record(&record(PartitionedBillingV1::new(original).unwrap()))
    );
}
#[test]
fn malformed_partition_identities_and_estimated_bills_are_refused() {
    let mut invalid = facts(2);
    invalid.partitions[1].scope = invalid.partitions[0].scope;
    assert!(PartitionedBillingV1::new(invalid).is_err());
    let mut invalid = facts(1);
    let class = invalid.partitions[0].classes.get_mut("tokens").unwrap();
    class.billed = Some(SelectedQuantity {
        count: class.estimated.unwrap(),
        source: UsageSource::Estimated,
    });
    assert!(PartitionedBillingV1::new(invalid).is_err());
    let mut invalid = facts(1);
    invalid.final_target = Some(99);
    assert!(PartitionedBillingV1::new(invalid).is_err());
    assert!(PartitionedBillingV1::new(facts(257)).is_err());
}
#[test]
fn legacy_recipe_cannot_carry_unsigned_billing_and_trailing_bytes_refuse() {
    let mut line = record(PartitionedBillingV1::new(facts(1)).unwrap());
    line.recipe = Recipe::V8;
    assert!(journal_body(&line).is_err());
    assert!(AuditChain::verify_window(&[line.clone()]).is_err());
    line.recipe = Recipe::V9;
    line.hash = digest_record(&line);
    let mut bytes = journal_body(&line).unwrap();
    bytes.push(0);
    assert!(from_journal_body(&bytes, &|_| None).is_err());
}

#[test]
fn undeployed_preparation_and_recovered_terminal_unknown_fee_survive() {
    let mut value = facts(2);
    value.final_target = Some(1);
    value.logical_request = LogicalRequest::DeliveredPreparation(1);
    value.fee.state = FeeState::Unknown;
    value.disposition = BillingDisposition::Cancel("client_gone".into());
    let second = &mut value.partitions[1];
    second.scope = PartitionScope::Attempt {
        preparation: 2,
        dispatch: None,
    };
    second.transport = Some(Transport::NoSend);
    second.finality = Finality::Unknown;
    second
        .classes
        .values_mut()
        .for_each(|class| class.billed = None);
    let mut line = record(PartitionedBillingV1::new(value).unwrap());
    line.usage.fee_count = 0;
    line.hash = digest_record(&line);
    let decoded = from_journal_body(&journal_body(&line).unwrap(), &|_| None)
        .unwrap()
        .unwrap();
    assert_eq!(decoded, line);
    let facts = decoded.unit.billing.unwrap();
    assert_eq!(facts.facts().fee.state, FeeState::Unknown);
    assert!(matches!(
        facts.facts().disposition,
        BillingDisposition::Cancel(_)
    ));
    assert_eq!(facts.facts().partitions.len(), 2);
}

#[test]
fn declared_class_grammar_and_bounds_refuse_whole_records() {
    for class in ["Upper", "with-dash", "", "wrong space"] {
        let mut value = facts(1);
        let quantity = value.partitions[0].classes.remove("tokens").unwrap();
        value.partitions[0].classes.insert(class.into(), quantity);
        assert!(PartitionedBillingV1::new(value).is_err());
    }
    let mut value = facts(1);
    let quantity = value.partitions[0].classes.remove("tokens").unwrap();
    value.partitions[0]
        .classes
        .insert("vendor:tokens".into(), quantity);
    let mut line = record(PartitionedBillingV1::new(value).unwrap());
    line.controls.hold_ref = Some("x".repeat(BILLING_RECORD_BYTES));
    line.hash = digest_record(&line);
    assert!(journal_body(&line).is_err());
    line.controls.hold_ref = None;
    line.unit.records.user = Some("x".repeat(4097));
    assert!(journal_body(&line).is_err());
}

/// `n` V9 (link.v2) lines with billing evidence, linked from the genesis as a chain seals them.
fn v9_chain(n: u64) -> Vec<AuditRecord> {
    let mut previous = String::new();
    (1..=n)
        .map(|k| {
            let mut line = record(PartitionedBillingV1::new(facts(2)).unwrap());
            line.what.unit_key = UnitKey::new(k);
            line.seq = k;
            line.chained_ms = 21_000 + k;
            line.prev_hash = std::mem::take(&mut previous);
            line.hash = digest_record(&line);
            previous.clone_from(&line.hash);
            line
        })
        .collect()
}

/// PM ruling D-AUDIT (2026-11-17): every tampering case is detected on a V9 chain. An edited line or
/// an edited count is a digest mismatch; an edited, dropped or reordered link breaks the walk; a
/// truncated tail walks (a prefix is a chain) but no longer ends at the head the chain published.
#[test]
fn every_tampering_of_a_v9_chain_is_detected() {
    use crate::record::{AuditBreakKind, AuditChain};
    let lines = v9_chain(4);
    assert!(lines.iter().all(|l| l.recipe == Recipe::V9));
    assert_eq!(AuditChain::verify_chain(&lines), Ok(()));
    let head = lines.last().unwrap().hash.clone();
    let kind = |chain: &[AuditRecord]| AuditChain::verify_chain(chain).map_err(|b| b.kind);

    let mut edited = lines.clone();
    edited[1].wall += 1;
    assert_eq!(
        kind(&edited),
        Err(AuditBreakKind::DigestMismatch),
        "edit a line"
    );

    let mut edited = lines.clone();
    edited[2].usage.fee_count += 1;
    assert_eq!(
        kind(&edited),
        Err(AuditBreakKind::DigestMismatch),
        "change a count"
    );
    let mut edited = lines.clone();
    edited[2].unit.billing = Some(PartitionedBillingV1::new(facts(3)).unwrap());
    assert_eq!(
        kind(&edited),
        Err(AuditBreakKind::DigestMismatch),
        "change the partition count"
    );

    let mut edited = lines.clone();
    edited[2].prev_hash.clone_from(&lines[0].hash);
    assert!(
        kind(&edited).is_err(),
        "edit a prev link to another real line"
    );
    let mut rehashed = edited.clone();
    rehashed[2].hash = digest_record(&rehashed[2]);
    assert!(
        kind(&rehashed).is_err(),
        "an edited prev link stays detected even when its line is rehashed"
    );

    let mut dropped = lines.clone();
    dropped.remove(1);
    assert!(
        matches!(
            kind(&dropped),
            Err(AuditBreakKind::LinkMismatch | AuditBreakKind::SequenceMismatch { .. })
        ),
        "drop a line: {:?}",
        kind(&dropped)
    );

    let mut reordered = lines.clone();
    reordered.swap(1, 2);
    assert!(
        matches!(
            kind(&reordered),
            Err(AuditBreakKind::LinkMismatch | AuditBreakKind::SequenceMismatch { .. })
        ),
        "reorder two lines: {:?}",
        kind(&reordered)
    );

    let truncated = &lines[..3];
    assert_eq!(kind(truncated), Ok(()), "a prefix walks");
    assert_ne!(
        truncated.last().unwrap().hash,
        head,
        "a truncated tail no longer ends at the published head"
    );
}

/// A2 v2 section 9 on the newest sealing recipe: a V9 (link.v2) line with billing evidence and a
/// records tail carries the delegate tail after the minted-via tail, round-trips through its
/// journal body, verifies, and any changed tail member breaks its digest. The same line without
/// the tail frames no delegate field and its body is the delegated body minus that tail.
#[test]
fn a_v9_line_with_billing_seals_the_delegate_tail_after_the_minted_via_tail() {
    use crate::record::AuditChain;
    let facts_of = || DelegateFacts {
        id: "dt_child".into(),
        chain: vec!["dt_root".into(), "dt_parent".into()],
        exp: 1_700_000_900,
        audience: None,
        ceiling: Some(5_000_000),
        scope_digest: [0x5c; 32],
    };
    let seal = |delegate: Option<DelegateFacts>| {
        let mut line = record(PartitionedBillingV1::new(facts(2)).unwrap());
        line.unit.records = RecordFacts {
            user: Some("user".into()),
            labels: vec![("label".into(), "value".into())],
        };
        line.unit.minted_via = Some(MintedVia {
            issuer: busbar_contract::kept::Text::fixed("issuer"),
            client: busbar_contract::kept::Text::fixed("client-1"),
        });
        line.unit.delegate = delegate;
        line.hash = digest_record(&line);
        line
    };
    let plain = seal(None);
    let delegated = seal(Some(facts_of()));
    assert_eq!(delegated.recipe, Recipe::V9);
    assert_ne!(plain.hash, delegated.hash, "the tail cannot be dropped");

    let plain_body = journal_body(&plain).unwrap();
    let body = journal_body(&delegated).unwrap();
    // A link line's body carries its own digest in its fixed header, and the tail moves that
    // digest, so the prefix is the delegated line's body with the tail taken off and its digest
    // kept: everything the line already seals, byte for byte, then the tail.
    let mut untailed = delegated.clone();
    untailed.unit.delegate = None;
    let untailed_body = journal_body(&untailed).unwrap();
    assert_eq!(untailed_body.len(), plain_body.len());
    assert_eq!(
        &body[..untailed_body.len()],
        untailed_body.as_slice(),
        "the delegate tail is appended after every tail the line already seals"
    );
    let tail = &body[untailed_body.len()..];
    assert_eq!(&tail[..4], 8u32.to_be_bytes().as_slice());
    assert_eq!(&tail[4..12], b"delegate".as_slice());
    assert_eq!(
        from_journal_body(&body, &|_| None).unwrap(),
        Some(delegated.clone())
    );
    assert_eq!(
        from_journal_body(&plain_body, &|_| None).unwrap(),
        Some(plain.clone())
    );
    assert_eq!(
        AuditChain::verify_chain(std::slice::from_ref(&delegated)),
        Ok(())
    );

    let json = expose::range_body(std::slice::from_ref(&plain), 1, 1);
    assert!(!json.contains("\"delegate"), "{json}");
    let json = expose::range_body(std::slice::from_ref(&delegated), 1, 1);
    assert!(json.contains("\"delegate_id\":\"dt_child\""), "{json}");
    assert!(
        json.contains(&format!(
            "\"delegate_scope_digest\":\"{}\"",
            "5c".repeat(32)
        )),
        "{json}"
    );

    type Tamper = (&'static str, fn(&mut DelegateFacts));
    let tampered: [Tamper; 6] = [
        ("id", |d| d.id.push('x')),
        ("chain", |d| d.chain.swap(0, 1)),
        ("exp", |d| d.exp -= 1),
        ("audience", |d| d.audience = Some("urn:other".into())),
        ("ceiling", |d| d.ceiling = None),
        ("scope digest", |d| d.scope_digest[0] ^= 1),
    ];
    for (member, tamper) in tampered {
        let mut forged = delegated.clone();
        tamper(forged.unit.delegate.as_mut().unwrap());
        assert_ne!(
            digest_record(&forged),
            delegated.hash,
            "changing the delegate {member} kept the digest"
        );
    }

    let mut over = facts_of();
    over.chain.push("dt_third".into());
    let mut line = seal(Some(over));
    line.hash = digest_record(&line);
    assert!(
        journal_body(&line).is_err(),
        "a delegate tail naming more ancestors than a token can hold"
    );
}

/// `body` with its first `skip` framed texts replaced by `texts`.
fn reframed(body: &[u8], skip: usize, texts: &[&str]) -> Vec<u8> {
    let mut at = 0;
    for _ in 0..skip {
        let len = u32::from_be_bytes(body[at..at + 4].try_into().expect("a length")) as usize;
        at += 4 + len;
    }
    let mut out = Vec::new();
    for text in texts {
        out.extend_from_slice(&(text.len() as u32).to_be_bytes());
        out.extend_from_slice(text.as_bytes());
    }
    out.extend_from_slice(&body[at..]);
    out
}

/// FORMATS2 (designer 1A-switch (a), FORMATS-PUBLISHED-NAMES): a selected-billing line is sealed
/// under a link recipe name and journalled under a tag no build wrote before (a dev build wrote
/// `busbar.audit.link.v2` and `audit.v9` with other layouts), and a body under the dev names is
/// never read as a record.
#[test]
fn a_billing_line_is_written_under_names_no_build_wrote_before() {
    let mut line = record(PartitionedBillingV1::new(facts(1)).unwrap());
    line.hash = digest_record(&line);
    assert_eq!(line.recipe.name(), "busbar.audit.billing_link.v1");
    let bytes = journal_body(&line).unwrap();
    let tag = b"audit.billing_line.v1";
    assert_eq!(&bytes[..4], &(tag.len() as u32).to_be_bytes());
    assert_eq!(&bytes[4..4 + tag.len()], tag);
    assert_eq!(from_journal_body(&bytes, &|_| None).unwrap(), Some(line));
    let dev = reframed(&bytes, 2, &["audit.v9", "busbar.audit.link.v2"]);
    assert!(
        !matches!(from_journal_body(&dev, &|_| None), Ok(Some(_))),
        "a body under the dev build's names is read as a record"
    );
}

/// PD-LIM1: a selected (V9) journal body of exactly BILLING_RECORD_BYTES (16 MiB) is written and read back;
/// one byte more is refused by the writer, and a body one byte over is refused by the reader.
#[test]
fn billing_record_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(BILLING_RECORD_BYTES, 16 * 1024 * 1024);
    let sized = |pad: usize| {
        let mut line = record(PartitionedBillingV1::new(facts(1)).unwrap());
        line.controls.hold_ref = Some("x".repeat(pad));
        line.hash = digest_record(&line);
        line
    };
    let base = journal_body(&sized(0)).unwrap().len();
    assert!(base < BILLING_RECORD_BYTES);
    let at_limit = sized(BILLING_RECORD_BYTES - base);
    let body = journal_body(&at_limit).expect("a 16 MiB body is written");
    assert_eq!(body.len(), BILLING_RECORD_BYTES);
    let decoded = from_journal_body(&body, &|_| None)
        .expect("a 16 MiB body is read")
        .expect("a record");
    assert_eq!(decoded, at_limit);
    assert!(
        journal_body(&sized(BILLING_RECORD_BYTES - base + 1)).is_err(),
        "one byte more is refused"
    );
    let mut over = body;
    over.push(0);
    assert_eq!(
        from_journal_body(&over, &|_| None).err(),
        Some("selected audit body exceeds its byte bound".to_owned())
    );
}

/// A sink that counts the bytes a body frames: four before each text, eight for each number.
struct Counting(usize);
impl crate::recipe::FieldSink for Counting {
    fn text(&mut self, _: &'static str, value: &str) {
        self.0 += 4 + value.len();
    }
    fn text_fmt(&mut self, _: &'static str, value: std::fmt::Arguments<'_>) {
        self.0 += 4 + std::fmt::format(value).len();
    }
    fn num(&mut self, _: &'static str, _: u64) {
        self.0 += 8;
    }
}

fn extension_bytes(billing: &PartitionedBillingV1) -> usize {
    let mut counting = Counting(0);
    billing.visit(&mut counting);
    counting.0
}

/// Grow `text` by up to `*extra` bytes, never past `cap`.
fn grow(text: &mut String, cap: usize, extra: &mut usize) {
    let add = cap.saturating_sub(text.len()).min(*extra);
    text.push_str(&"x".repeat(add));
    *extra -= add;
}

/// 256 attempts whose identity texts carry `extra` bytes more than the shortest valid ones, each text within
/// the 4096-byte identity bound.
fn padded(mut extra: usize) -> BillingFacts {
    let mut padded = facts(256);
    grow(&mut padded.request_member_group, 4096, &mut extra);
    for partition in &mut padded.partitions {
        partition.resource = Some("r".into());
    }
    for partition in &mut padded.partitions {
        grow(&mut partition.lane, 4096, &mut extra);
        for text in [
            partition.provider.as_mut(),
            partition.selected_member_group.as_mut(),
            partition.resource.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            grow(text, 4096, &mut extra);
        }
    }
    assert_eq!(extra, 0, "the facts hold the padding");
    padded
}

/// LIM-ATTEMPTS (billing): 256 attempt partitions are admitted, with or without the session partition ahead of
/// them; a 257th is refused.
#[test]
fn attempts_in_billing_admits_n_and_refuses_n_plus_one() {
    let session = || BillingPartition {
        scope: PartitionScope::Session,
        kind: TargetKind::Session,
        instance: "p".into(),
        lane: "p\u{1f}".into(),
        provider: None,
        selected_member_group: None,
        resource: None,
        transport: None,
        finality: Finality::Complete,
        classes: BTreeMap::new(),
    };
    let with_session = |attempts: u32| {
        let mut value = facts(attempts);
        value.partitions.insert(0, session());
        value
    };
    assert!(PartitionedBillingV1::new(facts(256)).is_ok());
    assert!(PartitionedBillingV1::new(facts(257)).is_err());
    let admitted = PartitionedBillingV1::new(with_session(256)).unwrap();
    assert_eq!(admitted.facts().partitions.len(), 257);
    assert!(PartitionedBillingV1::new(with_session(257)).is_err());
}

/// LIM-ID_BYTES (billing): an identity text of 4096 bytes is admitted, 4097 is refused, and so is the empty one.
#[test]
fn id_bytes_in_billing_admits_n_and_refuses_n_plus_one() {
    let group = |n: usize| {
        let mut value = facts(1);
        value.request_member_group = "g".repeat(n);
        value
    };
    assert!(PartitionedBillingV1::new(group(4096)).is_ok());
    assert!(PartitionedBillingV1::new(group(4097)).is_err());
    assert!(PartitionedBillingV1::new(group(0)).is_err());
    let provider = |n: usize| {
        let mut value = facts(1);
        value.partitions[0].provider = Some("p".repeat(n));
        value
    };
    assert!(PartitionedBillingV1::new(provider(4096)).is_ok());
    assert!(PartitionedBillingV1::new(provider(4097)).is_err());
    let reason = |n: usize| {
        let mut value = facts(1);
        value.disposition = BillingDisposition::Cancel("r".repeat(n));
        value
    };
    assert!(PartitionedBillingV1::new(reason(4096)).is_ok());
    assert!(PartitionedBillingV1::new(reason(4097)).is_err());
}

/// LIM-BILLING_BYTES (billing): a billing extension of exactly 4,194,304 framed bytes is admitted, one byte
/// more is refused.
#[test]
fn billing_bytes_in_billing_admits_n_and_refuses_n_plus_one() {
    const LIMIT: usize = 4_194_304;
    let floor = extension_bytes(&PartitionedBillingV1::new(padded(0)).unwrap());
    let exact = PartitionedBillingV1::new(padded(LIMIT - floor))
        .expect("an extension of exactly 4 MiB is admitted");
    assert_eq!(extension_bytes(&exact), LIMIT);
    assert!(
        PartitionedBillingV1::new(padded(LIMIT - floor + 1)).is_err(),
        "an extension of 4 MiB + 1 is refused"
    );
}

