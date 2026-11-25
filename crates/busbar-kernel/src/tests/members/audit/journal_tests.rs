// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::caps::Pass;
use busbar_contract::caps::{Audit as AuditStep, MeterClassId};
use busbar_contract::json;
use busbar_contract::json::JsonValueTrait as _;

use busbar_kernel_audit::journal::{from_journal_body, journal_body};
use busbar_kernel_audit::record::{AuditBreakKind, AuditChain};
use busbar_kernel_audit::sign::AuditSigningKey;

fn declared(name: &str) -> Option<MeterClassId> {
    ["tokens_in", "tokens_out"]
        .into_iter()
        .find(|c| *c == name)
        .map(MeterClassId::new)
}

const SEALING_NODE: u64 = 13;

fn sealed(n: u64) -> Vec<busbar_kernel_audit::record::AuditRecord> {
    // As production seals since SF-4 part 2 (4bc8cfec86): link lines, signed by no line (a page
    // stamp covers them), so nothing the journal must keep is held outside it.
    let mut chain = AuditChain::new().sealing_as(SEALING_NODE);
    (1..=n)
        .map(|unit| {
            let mut inputs = super::sign_tests::rich_inputs(unit);
            inputs.what.incarnation = 3;
            busbar_kernel_audit::record::Audit::seal(
                &mut chain,
                inputs,
                &Pass::<AuditStep>::mint(&crate::seal::acquire()),
            )
        })
        .collect()
}

#[test]
fn a_signed_record_round_trips_through_its_journal_body() {
    for record in sealed(3) {
        let back = from_journal_body(&journal_body(&record).expect("the body fits"), &declared)
            .expect("the body decodes")
            .expect("the body is an audit record");
        assert_eq!(back, record, "the journal lost or changed a field");
        assert_eq!(back.node, SEALING_NODE, "the journal lost the sealing node");
        assert_eq!(AuditChain::digest_of(&back), record.hash);
    }
    let back: Vec<_> = sealed(3)
        .iter()
        .map(|r| {
            from_journal_body(&journal_body(r).expect("the body fits"), &declared)
                .unwrap()
                .unwrap()
        })
        .collect();
    assert!(
        AuditChain::verify_chain(&back).is_ok(),
        "the decoded run walks from genesis"
    );
}

#[test]
fn a_body_that_is_not_an_audit_record_is_none_and_a_torn_one_is_an_error() {
    assert_eq!(from_journal_body(b"posting/counts", &declared), Ok(None));
    let body = journal_body(&sealed(1)[0]).expect("the body fits");
    assert!(body.starts_with(&("audit.link_line.v1".len() as u32).to_be_bytes()));
    assert!(from_journal_body(&body[..body.len() - 1], &declared).is_err());
    let mut longer = body.clone();
    longer.push(0);
    assert!(from_journal_body(&longer, &declared).is_err());
}

#[test]
fn a_class_nobody_declares_here_is_an_error_naming_it() {
    let body = journal_body(&sealed(1)[0]).expect("the body fits");
    let err = from_journal_body(&body, &|_| None).expect_err("no class resolves");
    assert!(err.contains("tokens_out"), "{err}");
}

#[test]
fn an_edited_journal_body_decodes_to_a_record_the_chain_walk_refuses() {
    let records = sealed(1);
    let mut body = journal_body(&records[0]).expect("the body fits");

    // The current recipes frame a quantity as text: a 4-byte length, then its digits.
    let needle = [0, 0, 0, 3, b'1', b'2', b'0'];
    let at = body
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("the quantity is in the body");
    body[at + needle.len() - 1] = b'1';
    let tampered = from_journal_body(&body, &declared).unwrap().unwrap();
    assert_eq!(tampered.usage.lines[0].quantity, 121);
    assert_eq!(
        AuditChain::verify_chain(std::slice::from_ref(&tampered)).map_err(|b| b.kind),
        Err(AuditBreakKind::DigestMismatch)
    );
}

#[test]
fn an_outcome_tag_that_does_not_re_render_is_refused_never_remapped_in_a_sealed_body() {
    let body = journal_body(&sealed(1)[0]).expect("the body fits");
    let tag = b"Refused(Admit, OverBudget)";
    let at = body
        .windows(tag.len())
        .position(|w| w == tag)
        .expect("the outcome tag is in the body");
    let mut forged = body.clone();
    forged[at + tag.len() - 2] = b'T';
    assert!(
        from_journal_body(&forged, &declared).is_err(),
        "a body carrying a tag that does not re-render decoded"
    );
}

/// RECIPE V7 FRAMES WHOLE AND FRACTIONAL QUANTITIES ALIKE (ADMIN-API-1.6 §3.2): every new seal is
/// `v7`, whatever its quantities; each quantity is exact decimal text in the digest and in the
/// journal; and the unit facts `v7` adds are digested, kept by the journal and published by the
/// range read under their recipe names.
#[test]
fn v7_frames_whole_and_fractional_quantities() {
    use busbar_kernel_audit::recipe::DigestValue;
    use busbar_kernel_audit::record::{Attempt, AttemptOutcome, UnitFacts};
    use busbar_kernel_audit::{Audit, AuditVerifyingKey, Recipe};
    let signer = AuditSigningKey::from_seed(&[73; 32]);
    let verify = AuditVerifyingKey::from_hex(&signer.public_key_hex()).unwrap();
    let mut chain = AuditChain::new()
        .signing_with(signer)
        .sealing_as(SEALING_NODE);
    let counts = ["120", "27.5", "121"];
    let records: Vec<_> = counts
        .iter()
        .enumerate()
        .map(|(index, count)| {
            let mut inputs = super::sign_tests::rich_inputs(index as u64 + 1);
            inputs.usage.lines[0].quantity = busbar_contract::Count::parse(count).unwrap();
            inputs.unit = UnitFacts {
                billing: None,
                wall_ms: 1_700_000_000_123 + index as u64,
                attribution: busbar_kernel_audit::attribution("team-a", "default", "acme"),
                boot_nonce: [0x5f; 16],
                status: 200,
                ttft_us: 0,
                total_us: 0,
                attempts: [
                    Some(Attempt {
                        outcome: AttemptOutcome::Failover,
                        target: busbar_contract::kept::Text::fixed("lane-a"),
                        reason: busbar_contract::kept::Text::fixed("upstream_5xx"),
                        us: 0,
                    }),
                    Some(Attempt {
                        outcome: AttemptOutcome::Ok,
                        target: busbar_contract::kept::Text::fixed("lane-b"),
                        reason: busbar_contract::kept::Text::EMPTY,
                        us: 7,
                    }),
                    None,
                    None,
                ],
                attempts_total: 2,
                records: Default::default(),
                delivery: None,
                minted_via: None,
                delegate: None,
            };
            Audit::seal(
                &mut chain,
                inputs,
                &Pass::<AuditStep>::mint(&crate::seal::acquire()),
            )
        })
        .collect();
    // Since SF-4 part 2 (4bc8cfec86) `seal` makes link lines, and the link line binds every fact the
    // v7 line does: each forged fact changes its fingerprint.
    assert!(
        records.iter().all(|r| r.recipe.is_link()),
        "every new seal is a link line, whole or fractional"
    );
    let mut forged = records[0].clone();
    forged.unit.wall_ms += 1;
    assert_ne!(
        AuditChain::digest_of(&forged),
        records[0].hash,
        "link wall_ms"
    );
    let mut forged = records[0].clone();
    forged.unit.attempts[1] = None;
    assert_ne!(
        AuditChain::digest_of(&forged),
        records[0].hash,
        "link attempts"
    );
    let mut forged = records[0].clone();
    forged.unit.attribution = busbar_kernel_audit::attribution("team-b", "default", "acme");
    assert_ne!(
        AuditChain::digest_of(&forged),
        records[0].hash,
        "link attribution"
    );
    let mut forged = records[1].clone();
    forged.usage.lines[0].quantity = busbar_contract::Count::parse("27.6").unwrap();
    assert_ne!(
        AuditChain::digest_of(&forged),
        records[1].hash,
        "link quantity"
    );
    // v7 is verify-only now, as v5 and v6 are: the chain a previous build sealed is rebuilt here as
    // it was sealed (v7, no link date), linked and signed again.
    let legacy = AuditSigningKey::from_seed(&[73; 32]);
    let mut previous = String::new();
    let records: Vec<_> = records
        .into_iter()
        .map(|mut record| {
            record.recipe = Recipe::V7;
            record.chained_ms = 0;
            record.prev_hash = std::mem::take(&mut previous);
            record.hash = AuditChain::digest_of(&record);
            record.signature = Some(legacy.sign_digest(&record.hash));
            previous.clone_from(&record.hash);
            record
        })
        .collect();
    assert!(
        records.iter().all(|r| r.recipe == Recipe::V7),
        "the rebuilt chain is v7, whole or fractional"
    );
    for (record, count) in records.iter().zip(counts) {
        let fields = super::digest_fields(record);
        let quantity = fields
            .iter()
            .find(|f| f.name == "lines[].quantity")
            .expect("a quantity is framed");
        assert_eq!(
            quantity.value,
            DigestValue::Text(count.to_string()),
            "the quantity is its exact decimal text"
        );
        let bytes = journal_body(record).unwrap();
        assert!(bytes.windows(8).any(|window| window == b"audit.v7"));
        let back = from_journal_body(&bytes, &declared).unwrap().unwrap();
        assert_eq!(&back, record, "the journal keeps every v7 fact");
        assert_eq!(journal_body(&back).unwrap(), bytes);
        AuditChain::verify_signature(&back, &verify).unwrap();
        assert_eq!(
            back.unit.attributed(),
            [Some("team-a"), Some("default"), Some("acme")]
        );
    }
    AuditChain::verify_chain(&records).unwrap();

    let mut forged = records[0].clone();
    forged.unit.wall_ms += 1;
    assert_ne!(AuditChain::digest_of(&forged), records[0].hash, "wall_ms");
    let mut forged = records[0].clone();
    forged.unit.attempts[1] = None;
    assert_ne!(AuditChain::digest_of(&forged), records[0].hash, "attempts");
    let mut forged = records[0].clone();
    forged.unit.attribution = busbar_kernel_audit::attribution("team-b", "default", "acme");
    assert_ne!(
        AuditChain::digest_of(&forged),
        records[0].hash,
        "attribution"
    );

    let mut torn = journal_body(&records[0]).unwrap();
    torn.pop();
    assert!(
        from_journal_body(&torn, &declared).is_err(),
        "a torn v7 tail"
    );

    let body: json::Value =
        json::parse_value(busbar_kernel_audit::expose::range_body(&records, 1, 3).as_bytes())
            .unwrap();
    assert_eq!(body["recipe"], busbar_kernel_audit::LINK_RECIPE);
    let first = &body["records"][0];
    assert_eq!(first["recipe"], "busbar.audit.digest.v7");
    assert_eq!(first["lines"][0]["quantity"], "120");
    assert_eq!(first["wall_ms"], "1700000000123");
    assert_eq!(first["boot_nonce"], "5f".repeat(16));
    assert_eq!(first["status"], "200");
    assert_eq!(first["attempts_count"], "2");
    assert_eq!(first["attempts"][0]["outcome"], "failover");
    assert_eq!(first["attempts"][0]["reason"], "upstream_5xx");
    assert_eq!(first["attempts"][1]["us"], "7");
    assert_eq!(first["attempts_total"], "2");
    assert_eq!(body["records"][1]["lines"][0]["quantity"], "27.5");
}

/// RED (ADMIN-API-1.6 §3.5): `records.user` and `records.labels` ride an optional tail after
/// `attempts_total`. A record that keeps neither frames nothing new, so its body and digest are
/// what `v7` sealed before the tail existed; one that keeps either seals, journals and publishes
/// it, and every byte of it is digested.
#[test]
fn v7_records_tail_is_sealed_only_when_kept() {
    use busbar_kernel_audit::record::UnitFacts;
    use busbar_kernel_audit::{Audit, RecordFacts};
    // Production link lines (SF-4 part 2, 4bc8cfec86): signed by no line, the position last.
    let mut chain = AuditChain::new().sealing_as(SEALING_NODE);
    let mut seal = |records: RecordFacts, unit: u64| {
        let mut inputs = super::sign_tests::rich_inputs(unit);
        inputs.unit = UnitFacts {
            records,
            ..UnitFacts::at(1_700_000_000_500 + unit)
        };
        Audit::seal(
            &mut chain,
            inputs,
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        )
    };
    let bare = seal(RecordFacts::default(), 1);
    let user = "u_00112233445566778899aabbccddeeff";
    let kept = seal(
        RecordFacts {
            user: Some(user.into()),
            labels: vec![
                (std::sync::Arc::from("x-team"), "payments".into()),
                (std::sync::Arc::from("x-cost-center"), String::new()),
            ],
        },
        2,
    );
    let labels_only = seal(
        RecordFacts {
            user: None,
            labels: vec![(std::sync::Arc::from("x-team"), "search".into())],
        },
        3,
    );

    // The record's content fields: a link line's trailer (linked_ms, seq, prev_hash) is its position,
    // framed after the content and the tail.
    let names = |record: &busbar_kernel_audit::AuditRecord| -> Vec<&'static str> {
        let mut names: Vec<&'static str> = super::digest_fields(record)
            .iter()
            .map(|field| field.name)
            .collect();
        if record.recipe.is_link() {
            assert_eq!(&names[names.len() - 3..], ["linked_ms", "seq", "prev_hash"]);
            names.truncate(names.len() - 3);
        }
        names
    };
    assert_eq!(
        names(&bare).last(),
        Some(&"attempts_total"),
        "a record that keeps neither frames no tail"
    );
    let tail = names(&kept);
    assert_eq!(
        &tail[tail.len() - 7..],
        [
            "user_present",
            "user",
            "labels_count",
            "labels[].name",
            "labels[].value",
            "labels[].name",
            "labels[].value",
        ]
    );

    for record in [&bare, &kept, &labels_only] {
        let bytes = journal_body(record).unwrap();
        let back = from_journal_body(&bytes, &declared).unwrap().unwrap();
        assert_eq!(
            &back, record,
            "the journal keeps the records tail as sealed"
        );
        assert_eq!(journal_body(&back).unwrap(), bytes);
        assert_eq!(AuditChain::digest_of(&back), record.hash);
    }
    let mut torn = journal_body(&kept).unwrap();
    torn.pop();
    assert!(
        from_journal_body(&torn, &declared).is_err(),
        "a torn records tail"
    );

    let mut forged = kept.clone();
    forged.unit.records.user = Some("u_ffeeddccbbaa99887766554433221100".into());
    assert_ne!(AuditChain::digest_of(&forged), kept.hash, "user");
    let mut forged = kept.clone();
    forged.unit.records.labels[0].1 = "billing".into();
    assert_ne!(AuditChain::digest_of(&forged), kept.hash, "a label value");
    let mut forged = kept.clone();
    forged.unit.records.labels.pop();
    assert_ne!(AuditChain::digest_of(&forged), kept.hash, "a dropped label");
    let mut forged = labels_only.clone();
    forged.unit.records = RecordFacts::default();
    assert_ne!(
        AuditChain::digest_of(&forged),
        labels_only.hash,
        "the tail cannot be dropped"
    );
    AuditChain::verify_chain(&[bare.clone(), kept.clone(), labels_only.clone()]).unwrap();

    let body: json::Value = json::parse_value(
        busbar_kernel_audit::expose::range_body(&[bare, kept, labels_only], 1, 3).as_bytes(),
    )
    .unwrap();
    let first = &body["records"][0];
    assert!(first.get("user_present").is_none(), "{first}");
    assert!(first.get("labels").is_none(), "{first}");
    let second = &body["records"][1];
    assert_eq!(second["user_present"], "1");
    assert_eq!(second["user"], user);
    assert_eq!(second["labels_count"], "2");
    assert_eq!(second["labels"][0]["name"], "x-team");
    assert_eq!(second["labels"][0]["value"], "payments");
    assert_eq!(second["labels"][1]["name"], "x-cost-center");
    assert_eq!(second["labels"][1]["value"], "");
    let third = &body["records"][2];
    assert_eq!(third["user_present"], "0");
    assert_eq!(third["user"], "");
    assert_eq!(third["labels"][0]["value"], "search");
}

/// THE UNIT ID (ADMIN-API-1.6 §3.4): `node_<16 hex>.<32 hex nonce>.<unit key>`, one formatter;
/// no id at all when the boot nonce is unavailable, or for a record sealed before `v7`.
/// RED (OPEN-3 18, delivery evidence): how a unit's answer reached its caller rides an optional
/// delivery tail, last of the unit's facts. A record that seals none keeps its body and digest; one
/// that seals it, with or without a records tail, journals it, round-trips it and digests every
/// byte of it. Words that are not the frozen tags, or a reason that disagrees with the state, are
/// never sealed and never decoded.
#[test]
fn the_delivery_tail_is_sealed_only_when_the_verdict_is() {
    use busbar_kernel_audit::record::UnitFacts;
    use busbar_kernel_audit::{Audit, DeliveryFacts, RecordFacts};
    let mut chain = AuditChain::new().sealing_as(SEALING_NODE);
    let mut seal = |records: RecordFacts, delivery: Option<DeliveryFacts>, unit: u64| {
        let mut inputs = super::sign_tests::rich_inputs(unit);
        inputs.unit = UnitFacts {
            records,
            delivery,
            ..UnitFacts::at(1_700_000_000_500 + unit)
        };
        Audit::seal(
            &mut chain,
            inputs,
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        )
    };
    let whole = DeliveryFacts::new("whole", None, 312).unwrap();
    let part = DeliveryFacts::new("part", Some("caller_gone"), 57).unwrap();
    let bare = seal(RecordFacts::default(), None, 1);
    let delivered = seal(RecordFacts::default(), Some(whole), 2);
    let both = seal(
        RecordFacts {
            user: None,
            labels: vec![(std::sync::Arc::from("x-team"), "search".into())],
        },
        Some(part),
        3,
    );

    assert!(DeliveryFacts::new("whole", Some("caller_gone"), 1).is_none());
    assert!(DeliveryFacts::new("part", None, 1).is_none());
    assert!(DeliveryFacts::new("most", Some("caller_gone"), 1).is_none());
    assert!(DeliveryFacts::new("none", Some("gone"), 1).is_none());

    let names = |record: &busbar_kernel_audit::AuditRecord| -> Vec<&'static str> {
        let mut names: Vec<&'static str> = super::digest_fields(record)
            .iter()
            .map(|field| field.name)
            .collect();
        if record.recipe.is_link() {
            names.truncate(names.len() - 3);
        }
        names
    };
    assert_eq!(names(&bare).last(), Some(&"attempts_total"));
    let tail = names(&delivered);
    assert_eq!(
        &tail[tail.len() - 4..],
        [
            "attempts_total",
            "delivery_state",
            "delivery_reason",
            "delivery_body_bytes"
        ],
        "a delivery with no records tail frames the delivery tail alone"
    );
    let tail = names(&both);
    assert_eq!(
        &tail[tail.len() - 4..],
        [
            "labels[].value",
            "delivery_state",
            "delivery_reason",
            "delivery_body_bytes"
        ],
        "the delivery tail follows the records tail"
    );

    for record in [&bare, &delivered, &both] {
        let bytes = journal_body(record).unwrap();
        let back = from_journal_body(&bytes, &declared).unwrap().unwrap();
        assert_eq!(
            &back, record,
            "the journal keeps the delivery tail as sealed"
        );
        assert_eq!(journal_body(&back).unwrap(), bytes);
        assert_eq!(AuditChain::digest_of(&back), record.hash);
    }
    let mut torn = journal_body(&delivered).unwrap();
    torn.pop();
    assert!(
        from_journal_body(&torn, &declared).is_err(),
        "a torn delivery tail"
    );

    let mut forged = delivered.clone();
    forged.unit.delivery = DeliveryFacts::new("whole", None, 313);
    assert_ne!(AuditChain::digest_of(&forged), delivered.hash, "body bytes");
    let mut forged = both.clone();
    forged.unit.delivery = DeliveryFacts::new("part", Some("deadline"), 57);
    assert_ne!(AuditChain::digest_of(&forged), both.hash, "the reason");
    let mut forged = delivered.clone();
    forged.unit.delivery = None;
    assert_ne!(
        AuditChain::digest_of(&forged),
        delivered.hash,
        "the delivery tail cannot be dropped"
    );
    AuditChain::verify_chain(&[bare.clone(), delivered.clone(), both.clone()]).unwrap();

    let body: json::Value = json::parse_value(
        busbar_kernel_audit::expose::range_body(&[bare, delivered, both], 1, 3).as_bytes(),
    )
    .unwrap();
    assert!(body["records"][0].get("delivery_state").is_none());
    let second = &body["records"][1];
    assert!(second.get("user_present").is_none(), "{second}");
    assert_eq!(second["delivery_state"], "whole");
    assert_eq!(second["delivery_reason"], "");
    assert_eq!(second["delivery_body_bytes"], "312");
    assert_eq!(body["records"][2]["delivery_reason"], "caller_gone");
}

/// RED (OAC-10-N4, OAUTH-CORE S14): the client a token core's issuer minted is sealed into the
/// unit's record. The minted-via tail stands last of the unit's facts, after any delivery tail, as
/// the body text `minted_via` and then the issuing provider and the client. A records tail stands
/// before it (empty when the record keeps neither user nor label), so the tail has one place. A
/// body carrying it decodes, re-encodes to the same bytes, and digests both of its texts: the
/// client cannot be dropped or changed without breaking the record's digest. The range read
/// publishes them as `minted_via_issuer` and `minted_via_client`. Written against the documented
/// body (docs/audit-chain-digest-v7.md), so it is red until the tail exists.
#[test]
fn the_minted_via_tail_is_sealed_journalled_and_digested() {
    use busbar_kernel_audit::record::UnitFacts;
    use busbar_kernel_audit::{Audit, DeliveryFacts};
    fn text(out: &mut Vec<u8>, value: &str) {
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    let mut chain = AuditChain::new().sealing_as(SEALING_NODE);
    let mut seal = |delivery: Option<DeliveryFacts>, unit: u64| {
        let mut inputs = super::sign_tests::rich_inputs(unit);
        inputs.unit = UnitFacts {
            delivery,
            ..UnitFacts::at(1_700_000_000_500 + unit)
        };
        Audit::seal(
            &mut chain,
            inputs,
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        )
    };
    let bare = seal(None, 1);
    let delivered = seal(DeliveryFacts::new("whole", None, 312), 2);
    assert_eq!(
        bare.recipe, delivered.recipe,
        "both records seal under the recipe production seals under"
    );
    let minted = |record: &busbar_kernel_audit::AuditRecord, client: &str| {
        let mut body = journal_body(record).unwrap();
        if record.unit.delivery.is_none() {
            // The records tail stands before a later tail, empty: no user, no label.
            body.extend_from_slice(&0u64.to_be_bytes());
            body.extend_from_slice(&0u64.to_be_bytes());
        }
        text(&mut body, "minted_via");
        text(&mut body, "issuer");
        text(&mut body, client);
        body
    };
    let names = |record: &busbar_kernel_audit::AuditRecord| -> Vec<&'static str> {
        let mut names: Vec<&'static str> = super::digest_fields(record)
            .iter()
            .map(|field| field.name)
            .collect();
        if record.recipe.is_link() {
            names.truncate(names.len() - 3);
        }
        names
    };

    let mut published = Vec::new();
    for (record, before) in [
        (&bare, "attempts_total"),
        (&delivered, "delivery_body_bytes"),
    ] {
        let body = minted(record, "client-1");
        let back = from_journal_body(&body, &declared)
            .expect("a body carrying the minted-via tail decodes")
            .expect("it is an audit record");
        assert_eq!(
            journal_body(&back).unwrap(),
            body,
            "the minted-via tail has one spelling"
        );
        assert_eq!(back.unit.delivery, record.unit.delivery);
        let tail = names(&back);
        assert_eq!(
            &tail[tail.len() - 3..],
            [before, "minted_via_issuer", "minted_via_client"],
            "the minted-via tail is framed last of the unit's facts"
        );
        let fields = super::digest_fields(&back);
        let client = fields
            .iter()
            .find(|field| field.name == "minted_via_client")
            .expect("the client is a digest field");
        assert_eq!(
            client.value,
            busbar_kernel_audit::recipe::DigestValue::Text("client-1".into())
        );
        let sealed = AuditChain::digest_of(&back);
        assert_ne!(sealed, record.hash, "the tail cannot be dropped");
        let other = from_journal_body(&minted(record, "client-2"), &declared)
            .unwrap()
            .unwrap();
        assert_ne!(
            AuditChain::digest_of(&other),
            sealed,
            "the client cannot be changed"
        );
        let mut torn = body.clone();
        torn.pop();
        assert!(
            from_journal_body(&torn, &declared).is_err(),
            "a torn minted-via tail"
        );
        published.push(back);
    }
    // A marker with nothing behind it, or an empty records tail with no later tail, is refused.
    let mut lone = journal_body(&bare).unwrap();
    lone.extend_from_slice(&0u64.to_be_bytes());
    lone.extend_from_slice(&0u64.to_be_bytes());
    text(&mut lone, "minted_via");
    assert!(
        from_journal_body(&lone, &declared).is_err(),
        "a lone marker"
    );

    let body: json::Value =
        json::parse_value(busbar_kernel_audit::expose::range_body(&published, 1, 2).as_bytes())
            .unwrap();
    for record in [&body["records"][0], &body["records"][1]] {
        assert_eq!(record["minted_via_issuer"], "issuer", "{record}");
        assert_eq!(record["minted_via_client"], "client-1", "{record}");
    }
    assert!(body["records"][0].get("delivery_state").is_none());
    assert_eq!(body["records"][1]["delivery_state"], "whole");
}

#[test]
fn unit_id_null_without_boot_nonce() {
    use busbar_kernel_audit::record::UnitId;
    assert_eq!(UnitId::of(0x0123_4567_89ab_cdef, [0; 16], 42), None);
    let id = UnitId::of(0x0123_4567_89ab_cdef, [0x5f; 16], 42).unwrap();
    assert_eq!(
        id.to_string(),
        format!("node_0123456789abcdef.{}.42", "5f".repeat(16))
    );
    let mut record = sealed(1).remove(0);
    assert_eq!(record.unit_id(), None, "a seal with no nonce names no unit");
    record.unit.boot_nonce = [0x5f; 16];
    assert_eq!(
        record.unit_id().map(|id| id.to_string()),
        Some(format!(
            "node_{SEALING_NODE:016x}.{}.{}",
            "5f".repeat(16),
            record.what.unit_key.get()
        ))
    );
}

/// RED (A2 v2 section 9, tests 10): a unit admitted on a delegated token seals the delegate tail
/// built from the token's verified claims. Its journal body is the body the same record sealed
/// without the tail (byte for byte what it was before the tail existed) followed by an empty
/// records tail, the text `delegate`, the token id, the ancestor count and ids, `exp`, the
/// audience and the ceiling (each behind its present flag) and the 32-byte scope digest
/// (docs/audit-chain-digest-v7.md). It round-trips to the sealed record, digests every member,
/// composes after the minted-via tail, and publishes the scope digest as the very `sc_digest` the
/// token's `credential.delegate` mint row carries. A record without it frames no delegate field.
#[test]
fn the_delegate_tail_is_sealed_journalled_digested_and_bound_to_the_mint_row() {
    use crate::governance::delegate_mint::sc_digest_hex;
    use crate::governance::delegate_token::{
        ChainLink, DelegateKeyset, DelegateMint, DelegateScopes,
    };
    use busbar_kernel_audit::record::UnitFacts;
    use busbar_kernel_audit::{Audit, DelegateFacts, MintedVia};
    fn text(out: &mut Vec<u8>, value: &str) {
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    const IAT: u64 = 1_700_000_000;
    const EXP: u64 = IAT + 900;
    const AUD: &str = "urn:test:mcp";

    let keys = DelegateKeyset::new(&[7; 32], &[]).expect("delegate keyset");
    let sc = DelegateScopes::from([(
        "a2audit_tool".to_owned(),
        ["b", "a"].into_iter().map(str::to_owned).collect(),
    )]);
    let ch = [ChainLink {
        j: keys.new_token_id("vk_root", None, EXP).expect("an id"),
        c: Some(9_000_000),
    }];
    let minted = keys
        .mint(&DelegateMint {
            sub: "vk_root",
            g: None,
            ch: &ch,
            sc: &sc,
            a: Some(AUD),
            iat: IAT,
            exp: EXP,
            c: Some(5_000_000),
            via: None,
        })
        .expect("mint");
    let claims = keys
        .verify(&minted.token, IAT, Some(AUD))
        .expect("the delegate verifies");
    let facts = claims.audit_facts();
    assert_eq!(facts.id, minted.id);
    assert_eq!(facts.chain, [ch[0].j.clone()]);
    assert_eq!(facts.exp, EXP);
    assert_eq!(facts.audience.as_deref(), Some(AUD));
    assert_eq!(facts.ceiling, Some(5_000_000));

    // Each record is the first of its own chain, so two seals of one unit differ only by the tail.
    let seal = |delegate: Option<DelegateFacts>, minted_via: Option<MintedVia>| {
        let mut chain = AuditChain::new().sealing_as(SEALING_NODE);
        let mut inputs = super::sign_tests::rich_inputs(1);
        inputs.unit = UnitFacts {
            delegate,
            minted_via,
            ..UnitFacts::at(1_700_000_000_501)
        };
        Audit::seal(
            &mut chain,
            inputs,
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
        )
    };
    let plain = seal(None, None);
    let delegated = seal(Some(facts.clone()), None);

    // The body's header carries the record's own fingerprint, which seals the tail (asserted
    // below): beside it, the delegated body is the plain one followed by the tail.
    let mut header = plain.clone();
    header.hash = delegated.hash.clone();
    let mut expected = journal_body(&header).unwrap();
    expected.extend_from_slice(&0u64.to_be_bytes());
    expected.extend_from_slice(&0u64.to_be_bytes());
    text(&mut expected, "delegate");
    text(&mut expected, &minted.id);
    expected.extend_from_slice(&1u64.to_be_bytes());
    text(&mut expected, &ch[0].j);
    expected.extend_from_slice(&EXP.to_be_bytes());
    expected.extend_from_slice(&1u64.to_be_bytes());
    text(&mut expected, AUD);
    expected.extend_from_slice(&1u64.to_be_bytes());
    expected.extend_from_slice(&5_000_000u64.to_be_bytes());
    expected.extend_from_slice(&32u32.to_be_bytes());
    expected.extend_from_slice(&facts.scope_digest);
    let body = journal_body(&delegated).unwrap();
    assert_eq!(
        body, expected,
        "the delegated body is the plain body followed by the documented tail"
    );
    let back = from_journal_body(&body, &declared)
        .expect("a body carrying the delegate tail decodes")
        .expect("it is an audit record");
    assert_eq!(back, delegated, "the journal lost or changed the tail");
    assert_eq!(AuditChain::digest_of(&back), delegated.hash);
    assert!(AuditChain::verify_chain(std::slice::from_ref(&back)).is_ok());
    assert_ne!(delegated.hash, plain.hash, "the tail cannot be dropped");
    // Changing any one member of the tail breaks the sealed digest.
    type Tamper = (&'static str, fn(&mut DelegateFacts));
    let tampered: [Tamper; 7] = [
        ("id", |d| d.id.push('x')),
        ("chain id", |d| d.chain[0].push('x')),
        ("chain dropped", |d| d.chain.clear()),
        ("exp", |d| d.exp += 1),
        ("audience", |d| d.audience = None),
        ("ceiling", |d| d.ceiling = Some(5_000_001)),
        ("scope digest", |d| d.scope_digest[31] ^= 1),
    ];
    for (member, tamper) in tampered {
        let mut forged = delegated.clone();
        tamper(
            forged
                .unit
                .delegate
                .as_mut()
                .expect("the delegated record seals a tail"),
        );
        assert_ne!(
            AuditChain::digest_of(&forged),
            delegated.hash,
            "changing the delegate {member} kept the sealed digest"
        );
        assert!(
            AuditChain::verify_chain(std::slice::from_ref(&forged)).is_err(),
            "a record whose delegate {member} changed still verifies"
        );
    }
    let mut torn = body.clone();
    torn.pop();
    assert!(
        from_journal_body(&torn, &declared).is_err(),
        "a torn delegate tail"
    );

    let names = |record: &busbar_kernel_audit::AuditRecord| -> Vec<&'static str> {
        super::digest_fields(record)
            .iter()
            .map(|field| field.name)
            .collect()
    };
    assert!(
        !names(&plain)
            .iter()
            .any(|name| name.starts_with("delegate")),
        "a record admitted on no delegated token frames no delegate field"
    );
    let fields = super::digest_fields(&delegated);
    for member in [
        "delegate",
        "delegate_id",
        "delegate_chain_count",
        "delegate_exp",
        "delegate_audience",
        "delegate_ceiling",
        "delegate_scope_digest",
    ] {
        assert!(
            fields.iter().any(|field| field.name == member),
            "{member} is digested"
        );
    }

    // After the minted-via tail, when the unit has both.
    let both = seal(
        Some(facts.clone()),
        Some(MintedVia {
            issuer: "issuer".into(),
            client: "client-1".into(),
        }),
    );
    let tail = names(&both);
    let via = tail.iter().position(|name| *name == "minted_via_client");
    let mark = tail.iter().position(|name| *name == "delegate");
    assert!(
        via.zip(mark).is_some_and(|(via, mark)| via < mark),
        "the delegate tail follows the minted-via tail: {tail:?}"
    );
    let back = from_journal_body(&journal_body(&both).unwrap(), &declared)
        .unwrap()
        .unwrap();
    assert_eq!(back, both);
    assert_eq!(AuditChain::digest_of(&back), both.hash);

    // The record publishes the digest its token's mint row carries as `sc_digest`.
    let published: json::Value = json::parse_value(
        busbar_kernel_audit::expose::range_body(std::slice::from_ref(&delegated), 1, 1).as_bytes(),
    )
    .unwrap();
    let record = &published["records"][0];
    assert_eq!(record["delegate_id"], minted.id.as_str(), "{record}");
    assert_eq!(
        record["delegate_scope_digest"],
        sc_digest_hex(&sc).as_str(),
        "the record's scope digest is the mint row's sc_digest: {record}"
    );
}

/// `body` with its first `skip` framed texts replaced by `texts`.
pub(super) fn reframed(body: &[u8], skip: usize, texts: &[&str]) -> Vec<u8> {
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

/// FORMATS2 (designer 1A-switch (a), FORMATS-PUBLISHED-NAMES: unreachable read arms go): no
/// 1.6.0 store holds a record under the dev builds' recipes `busbar.audit.digest.v2`, `.v4`,
/// `.v5`, `.v6` (journal tags `audit.v4`, `audit.v5`, `audit.v6`; 1.5.5 named no recipe), so a
/// body under one is never read: neither its head nor its record.
#[test]
fn a_body_under_a_retired_recipe_is_never_read() {
    use busbar_kernel_audit::journal::head_from_journal_body;
    let mut chain = AuditChain::new().sealing_as(SEALING_NODE);
    let (record, ()) = chain
        .seal_for_journal(
            super::sign_tests::rich_inputs(1),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
            |_| Ok::<(), ()>(()),
        )
        .expect("the stage accepts");
    let body = journal_body(&record).expect("the body fits");
    assert!(
        matches!(head_from_journal_body(&body), Ok(Some(_))),
        "this build's own body reads"
    );
    for retired in [
        &["audit.v5", "busbar.audit.digest.v5"][..],
        &["audit.v6", "busbar.audit.digest.v6"],
        &["audit.v4", "busbar.audit.digest.v4"],
        &["audit.v4", "busbar.audit.digest.v2", "USD"],
    ] {
        let forged = reframed(&body, 2, retired);
        assert!(
            !matches!(head_from_journal_body(&forged), Ok(Some(_))),
            "{retired:?}: a head was read under a retired recipe"
        );
        assert!(
            !matches!(from_journal_body(&forged, &declared), Ok(Some(_))),
            "{retired:?}: a record was read under a retired recipe"
        );
    }
}

/// FORMATS-R1 (designer 1A-switch r1/f1): `audit.v7` / `busbar.audit.digest.v7` keep their names in
/// 1.6.0 only because their bytes are the bytes development builds wrote. This pins the `audit.v7`
/// journal body of one per-record-signed `v7` record field by field, framed here by hand (a text or
/// blob is its big-endian u32 length then its bytes, a number its big-endian u64, an optional value
/// a u64 0, or a u64 1 then the value), independently of the crate's writer. The digest preimage is
/// pinned against the published page by
/// `published_recipe_tests::the_published_table_still_describes_what_this_build_seals`. If this
/// goes red, the `v7` layout moved: restore it, or give the layout a fresh name (f1); do not
/// re-capture the expected bytes.
#[test]
fn the_audit_v7_journal_body_is_the_layout_development_builds_wrote() {
    fn text(out: &mut Vec<u8>, s: &[u8]) {
        out.extend_from_slice(&u32::try_from(s.len()).unwrap().to_be_bytes());
        out.extend_from_slice(s);
    }
    fn num(out: &mut Vec<u8>, n: u64) {
        out.extend_from_slice(&n.to_be_bytes());
    }
    fn some_text(out: &mut Vec<u8>, s: &[u8]) {
        num(out, 1);
        text(out, s);
    }

    let mut chain = AuditChain::new();
    let (record, ()) = chain
        .seal_for_journal(
            super::sign_tests::rich_inputs(1),
            &Pass::<AuditStep>::mint(&crate::seal::acquire()),
            |_| Ok::<(), ()>(()),
        )
        .expect("the test builder seals one v7 record");
    assert_eq!(record.recipe, busbar_kernel_audit::Recipe::V7);
    assert!(record.signature.is_none() && record.key_id.is_none());
    let correlation = record
        .correlation_hash
        .clone()
        .expect("the fixture names a correlation label");

    let mut expected = Vec::new();
    // The tag, the recipe, the position and the per-record-signed head.
    text(&mut expected, b"audit.v7");
    text(&mut expected, b"busbar.audit.digest.v7");
    num(&mut expected, record.seq);
    text(&mut expected, record.prev_hash.as_bytes());
    text(&mut expected, record.hash.as_bytes());
    num(&mut expected, 0); // no signature
    num(&mut expected, 0); // no key id
                           // What and when.
    text(&mut expected, b"principal");
    text(&mut expected, b"pseudonym-1");
    num(&mut expected, 1); // unit_key
    num(&mut expected, 0); // incarnation
    text(&mut expected, b"chat.completion");
    some_text(&mut expected, b"upstream-a");
    num(&mut expected, 1);
    num(&mut expected, 501); // parent
    some_text(&mut expected, b"hook-head-before");
    some_text(&mut expected, b"hook-head-after");
    num(&mut expected, 1_700_000_001); // wall
    num(&mut expected, 1_000); // mono
    num(&mut expected, record.node);
    text(&mut expected, b"client");
    // The outcome.
    text(&mut expected, b"Refused(Admit, OverBudget)");
    some_text(&mut expected, b"Admit");
    text(&mut expected, b"Error");
    num(&mut expected, 1); // hook_failed
    text(&mut expected, b"-7");
    num(&mut expected, 1); // stale_policy
                           // Usage: every quantity as exact decimal text (never a whole-count u64).
    num(&mut expected, 2);
    text(&mut expected, b"tokens_out");
    text(&mut expected, b"120");
    num(&mut expected, 5); // a locator source
    text(&mut expected, b"Response");
    text(&mut expected, b"/usage/output_tokens");
    num(&mut expected, 0);
    text(&mut expected, b"tokens_in");
    text(&mut expected, b"44");
    num(&mut expected, 0); // a count source
    num(&mut expected, 1);
    num(&mut expected, 9_000); // tier_bp
    num(&mut expected, 1); // fee_count
    num(&mut expected, 1); // the rate-card key is present (never a legacy ordinal)
    text(&mut expected, &[3; 20]);
    text(&mut expected, b"chain:free>paid");
    // Controls.
    some_text(&mut expected, b"hold-1");
    some_text(&mut expected, b"settle-1");
    some_text(&mut expected, b"slice-1");
    some_text(&mut expected, b"lease-1");
    num(&mut expected, 4); // lease_epoch
    num(&mut expected, 7); // policy_epoch
    num(&mut expected, 1);
    text(&mut expected, b"compress");
    text(&mut expected, b"modify");
    num(&mut expected, 0);
    num(&mut expected, 1); // replayed
    num(&mut expected, 2);
    num(&mut expected, 1_001);
    num(&mut expected, 1_002);
    some_text(&mut expected, correlation.as_bytes());
    // The v7 unit facts (all default here), and no records, delivery, minted-via or delegate tail.
    num(&mut expected, 0); // wall_ms
    text(&mut expected, b""); // attribution
    text(&mut expected, &[0; 16]); // boot_nonce
    num(&mut expected, 0); // status
    num(&mut expected, 0); // ttft_us
    num(&mut expected, 0); // total_us
    num(&mut expected, 0); // attempts used
    num(&mut expected, 0); // attempts_total

    let body = journal_body(&record).expect("the body fits");
    assert_eq!(
        body, expected,
        "the audit.v7 journal body MOVED from the layout development builds wrote. Restore it, or \
         give the layout a fresh name (FORMATS-R1 / f1); do not re-capture these bytes."
    );
    let back = from_journal_body(&body, &declared)
        .expect("the body decodes")
        .expect("the body is an audit record");
    assert_eq!(back, record);
    assert_eq!(AuditChain::digest_of(&back), record.hash);
}
