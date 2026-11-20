// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `busbar.audit.link.v2` (`Recipe::V9`) lines, as the node publishes them, checked from the outside
//! by `docs/audit-link-v2.md` alone: the canonical hash over the billing tables, the page stamp
//! that vouches for them, and no per-line signature.

use super::*;
use busbar_contract::caps::{Outcome, UnitKey};
use busbar_kernel_audit::record::billing::{
    BillingClass, BillingDisposition, BillingEra, BillingFacts, BillingPartition, FeeState,
    Finality, LogicalFee, LogicalRequest, PartitionScope, PartitionedBillingV1, SelectedQuantity,
    SessionOrigin, TargetKind, Transport, UsageSource,
};
use busbar_kernel_audit::{
    AuditKeySet, AuditRecord, AuditSigningKey, Controls, DeliveryFacts, FinishClass, LiveSigner,
    Notary, OpClassId, OutcomeFacts, Recipe, Stamp, StampKind, Subject, UnitFacts, Usage, What,
    LINK_RECIPE, LINK_RECIPE_V2, STAMP_DOMAIN,
};

fn signer() -> AuditSigningKey {
    AuditSigningKey::from_seed(&[42; 32])
}

fn keys() -> Value {
    let mut keys = AuditKeySet::new();
    keys.insert(AuditVerifyingKey::from_hex(&signer().public_key_hex()).unwrap());
    json::parse_value(busbar_kernel_audit::expose::keys_body(&keys).as_bytes()).unwrap()
}

/// Complete selected billing evidence: a session partition and `attempts` committed attempts,
/// with known, unknown and selected-but-unbilled quantities.
fn facts(attempts: u32) -> BillingFacts {
    let reported = SelectedQuantity {
        count: 12u64.into(),
        source: UsageSource::Reported,
    };
    let estimated = SelectedQuantity {
        count: 50u64.into(),
        source: UsageSource::Estimated,
    };
    let mut partitions = vec![BillingPartition {
        scope: PartitionScope::Session,
        kind: TargetKind::Session,
        instance: "p".into(),
        lane: "p\u{1f}".into(),
        provider: None,
        selected_pool: None,
        resource: None,
        transport: None,
        finality: Finality::Complete,
        classes: [(
            "requests".to_owned(),
            BillingClass {
                reported: Some(1u64.into()),
                floor: None,
                estimated: None,
                selected: Some(SelectedQuantity {
                    count: 1u64.into(),
                    source: UsageSource::Reported,
                }),
                billed: None,
                rate_high_water: 1u64.into(),
            },
        )]
        .into_iter()
        .collect(),
    }];
    partitions.extend((1..=attempts).map(|preparation| {
        BillingPartition {
            scope: PartitionScope::Attempt {
                preparation,
                dispatch: Some(preparation),
            },
            kind: TargetKind::Model,
            instance: "p".into(),
            lane: "p\u{1f}model".into(),
            provider: Some("configured".into()),
            selected_pool: Some("p\u{1f}selected".into()),
            resource: Some("resource-a".into()),
            transport: Some(Transport::Committed),
            finality: Finality::Complete,
            classes: [
                (
                    "input_tokens".to_owned(),
                    BillingClass {
                        reported: Some(reported.count),
                        floor: Some(3u64.into()),
                        estimated: Some(50u64.into()),
                        selected: Some(reported),
                        billed: Some(reported),
                        rate_high_water: reported.count,
                    },
                ),
                (
                    "output_tokens".to_owned(),
                    BillingClass {
                        reported: None,
                        floor: None,
                        estimated: Some(50u64.into()),
                        selected: Some(estimated),
                        billed: None,
                        rate_high_water: 0u64.into(),
                    },
                ),
            ]
            .into_iter()
            .collect(),
        }
    }));
    BillingFacts {
        revision: 9,
        request_pool: "p\u{1f}original".into(),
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
            lane: None,
            era: BillingEra {
                effective_from: 19,
                entry_id: None,
            },
        },
        disposition: BillingDisposition::End,
        far_end_answered: true,
        caller_bytes_committed: true,
        final_target: Some(attempts),
        partitions,
    }
}

/// One V9 line of node 21, as a sealing chain builds it (no signature, no key).
fn line(unit_key: u64, attempts: u32) -> AuditRecord {
    AuditRecord {
        subject: Subject::principal("principal"),
        what: What {
            unit_key: UnitKey::new(unit_key),
            incarnation: u64::MAX,
            op_class: OpClassId::new("example.operation"),
            destination: Some("p\u{1f}model".into()),
            parent: None,
            pre_hook_head: None,
            post_hook_head: None,
        },
        wall: 1_700_000_000,
        mono: 21,
        node: 21,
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
            billing: Some(PartitionedBillingV1::new(facts(attempts)).unwrap()),
            ..UnitFacts::at(1_700_000_000_000)
        },
        linked_ms: 0,
        seq: 0,
        prev_hash: String::new(),
        recipe: Recipe::V9,
        hash: String::new(),
        signature: None,
        key_id: None,
    }
}

/// Three V9 lines linked from genesis, published by the node's own range read: the second keeps a
/// records tail, the third a delivery tail.
fn published() -> Vec<Value> {
    let mut previous = String::new();
    let records: Vec<AuditRecord> = (1u64..=3)
        .map(|seq| {
            let mut record = line(seq, u32::try_from(seq).unwrap());
            if seq == 2 {
                record.unit.records.user = Some("u_alice".into());
                record
                    .unit
                    .records
                    .labels
                    .push((std::sync::Arc::from("x-team"), "support".into()));
            }
            if seq == 3 {
                record.unit.delivery = DeliveryFacts::new("part", Some("caller_gone"), 9);
            }
            record.seq = seq;
            record.linked_ms = 1_700_000_000_000 + seq;
            record.prev_hash = std::mem::take(&mut previous);
            record.hash = busbar_kernel_audit::digest_record(&record);
            previous.clone_from(&record.hash);
            record
        })
        .collect();
    let body: Value =
        json::parse_value(busbar_kernel_audit::expose::range_body(&records, 1, 3).as_bytes())
            .unwrap();
    body["records"].as_array().unwrap().to_vec()
}

/// A live page over `from..=to` of `lines`, signed by the Bootstrap key.
fn page(lines: &[Value], from: u64, to: u64) -> Value {
    let (notary, _) = signer().into_grants(LiveSigner::SameAsBootstrap).unwrap();
    let stamp = Notary::new(notary)
        .sign_stamp(Stamp {
            node: 21,
            from,
            to,
            fingerprint: Fingerprint::from_hex(
                lines[usize::try_from(to - 1).unwrap()]["hash"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
            kind: StampKind::Live,
            sealer: 21,
            host: "host-a".into(),
            every: 1,
            stamped_ms: 1_700_000_000_100,
            down_from_ms: 0,
            down_to_ms: 0,
            crypto: String::new(),
            sig_alg: String::new(),
            key_id: String::new(),
            key_cert: 0,
            signature: Vec::new(),
        })
        .unwrap();
    json::json!({"node": stamp.node, "from": stamp.from, "to": stamp.to,
        "fingerprint": stamp.fingerprint.to_string(), "kind": stamp.kind.as_str(),
        "sealer": stamp.sealer, "host": stamp.host, "every": stamp.every,
        "stamped_ms": stamp.stamped_ms, "down_from_ms": stamp.down_from_ms,
        "down_to_ms": stamp.down_to_ms, "crypto": stamp.crypto, "sig_alg": stamp.sig_alg,
        "key_id": stamp.key_id, "key_cert": stamp.key_cert, "signature": hex::encode(stamp.signature)})
}

/// The window 1..=2 with line 3 as cover, under the stamps given.
fn range(lines: &[Value], stamps: Vec<Value>) -> Value {
    json::json!({"recipe": LINK_RECIPE, "signature_domain": STAMP_DOMAIN,
        "algorithm": SIGNATURE_ALGORITHM, "from": 1, "to": 2,
        "records": &lines[..2], "cover": &lines[2..], "stamps": stamps,
        "certs": [], "anchor": null, "seal_row": null})
}

/// RED FIRST (FIX-AUDIT-VERIFY-LINK-V2): the node seals V9 lines whenever a unit carries selected
/// billing evidence, so a stamped range holding them must verify from the outside.
#[test]
fn a_stamped_link_v2_range_verifies() {
    let lines = published();
    assert!(lines.iter().all(|line| line["recipe"] == LINK_RECIPE_V2));
    assert!(lines.iter().all(|line| line["signature"].is_null()));
    let report = verify(&keys(), &range(&lines, vec![page(&lines, 1, 3)]), None).unwrap();
    assert_eq!(report["result"], "signed-consistent-window");
    assert_eq!(report["authenticated_records"], 2);
    assert_eq!(report["all_requested_records_authenticated"], true);
    assert_eq!(report["legacy_signed_lines"], 0);
    assert!(report["unauthenticated_tail"].is_null());
}
