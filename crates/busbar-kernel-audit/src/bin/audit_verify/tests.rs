// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::json::JsonValueMutTrait;
use busbar_kernel_audit::{AuditChain, AuditKeySet, AuditSigningKey};

fn signer() -> AuditSigningKey {
    AuditSigningKey::from_seed(&[42; 32])
}

fn keys() -> Value {
    let mut keys = AuditKeySet::new();
    keys.insert(AuditVerifyingKey::from_hex(&signer().public_key_hex()).unwrap());
    json::parse_value(busbar_kernel_audit::expose::keys_body(&keys).as_bytes()).unwrap()
}

/// The key-set read of a key that signed nothing here.
fn other_keys() -> Value {
    let other = AuditSigningKey::from_seed(&[43; 32]);
    let mut keys = AuditKeySet::new();
    keys.insert(AuditVerifyingKey::from_hex(&other.public_key_hex()).unwrap());
    json::parse_value(busbar_kernel_audit::expose::keys_body(&keys).as_bytes()).unwrap()
}

fn sign_with(record: &mut Value, key: &AuditSigningKey) {
    let hash = record_digest(record).unwrap();
    record["hash"] = json::json!(hash);
    record["signature"] = json::json!(key.sign_digest(&hash));
    record["key_id"] = json::json!(key.key_id());
}

fn sign(record: &mut Value) {
    sign_with(record, &signer());
}

fn head(record: &Value) -> Value {
    json::json!({
        "recipe": DIGEST_RECIPE_V7,
        "signature_domain": SIGNATURE_DOMAIN,
        "algorithm": SIGNATURE_ALGORITHM,
        "next_seq": record_number(record, "seq").unwrap() + 1,
        "head": {
            "seq": record_number(record, "seq").unwrap(),
            "wall": record_number(record, "wall").unwrap(),
            "hash": record["hash"],
            "signature": record["signature"],
            "key_id": record["key_id"]
        }
    })
}

/// One per-record-signed `busbar.audit.digest.v7` record, as this build publishes it
/// (`expose::record_json`), unsigned: the record every signed-window test chains. FORMATS2
/// (designer 1A-switch (a)): the windows were chained from the `v4` page's example, a recipe the
/// verifier no longer reads.
fn template() -> Value {
    use busbar_contract::caps::{Outcome, UnitKey};
    use busbar_kernel_audit::{
        AuditRecord, Controls, FinishClass, HookApplied, HookHead, OpClassId, OutcomeFacts,
        QuantitySource, Recipe, Subject, Usage, UsageLine, What,
    };
    let record = AuditRecord {
        subject: Subject::principal("operator"),
        what: What {
            unit_key: UnitKey::new(9),
            incarnation: 3,
            op_class: OpClassId::new("example.operation"),
            destination: Some(busbar_contract::kept::Text::fixed("upstream-a")),
            parent: None,
            pre_hook_head: None,
            post_hook_head: None,
        },
        wall: 1700000000,
        mono: 1000,
        node: 9,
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
            lines: vec![UsageLine {
                class: busbar_contract::ids::MeterClassId::new("input"),
                quantity: 27u64.into(),
                source: QuantitySource::Count,
                estimated: false,
            }],
            tier_bp: 10000,
            fee_count: 1,
            rate_card_version: Some([0x4a; 20]),
            bucket_chain_ref: String::new(),
        },
        controls: Controls {
            hooks_applied: vec![HookApplied {
                hook: busbar_contract::kept::Text::fixed("first"),
                head: HookHead::Modify,
                failed: false,
            }],
            children: vec![UnitKey::new(11), UnitKey::new(12)],
            ..Controls::default()
        },
        correlation_hash: None,
        unit: busbar_kernel_audit::UnitFacts::default(),
        chained_ms: 0,
        seq: 1,
        prev_hash: String::new(),
        recipe: Recipe::V7,
        hash: String::new(),
        signature: None,
        key_id: None,
    };
    let record: Value =
        json::parse_value(busbar_kernel_audit::expose::record_json(&record).as_bytes()).unwrap();
    assert_eq!(record["recipe"], DIGEST_RECIPE_V7);
    record
}

fn chain() -> (Value, Value, Value) {
    let template = template();
    let mut previous = String::new();
    let mut records = Vec::new();
    for seq in 1..=3 {
        let mut record = template.clone();
        record["seq"] = json::json!(seq.to_string());
        record["prev_hash"] = json::json!(previous);
        sign(&mut record);
        text(&record, "hash").unwrap().clone_into(&mut previous);
        records.push(record);
    }
    let head = head(records.last().unwrap());
    let range = json::json!({
        "recipe": DIGEST_RECIPE_V7,
        "signature_domain": SIGNATURE_DOMAIN,
        "algorithm": SIGNATURE_ALGORITHM,
        "from": 1,
        "to": 3,
        "records": records,
        "anchor": head["head"].clone()
    });
    (keys(), range, head)
}

#[test]
fn current_producer_output_verifies_with_wide_numbers_and_repeated_groups() {
    use busbar_contract::caps::{Outcome, UnitKey};
    use busbar_kernel_audit::{
        AuditRecord, Controls, FinishClass, HookApplied, HookHead, OpClassId, OutcomeFacts,
        QuantitySource, Recipe, Subject, Usage, UsageLine, What,
    };
    let mut record = AuditRecord {
        subject: Subject::principal("operator\nquoted\""),
        what: What {
            unit_key: UnitKey::new(9),
            incarnation: u64::MAX,
            op_class: OpClassId::new("example.operation"),
            destination: Some(busbar_contract::kept::Text::fixed("λ|é")),
            parent: Some(UnitKey::new(8)),
            pre_hook_head: None,
            post_hook_head: None,
        },
        wall: 1700000000,
        mono: u64::MAX,
        node: u64::MAX,
        origin_kind: "client",
        outcome: OutcomeFacts {
            unit_end: Outcome::Completed,
            step: None,
            finish: FinishClass::Complete,
            hook_failed: true,
            emission_delta: i64::MIN,
            stale_policy: true,
        },
        usage: Usage {
            lines: vec![
                UsageLine {
                    class: busbar_contract::ids::MeterClassId::new("input"),
                    quantity: u64::MAX.into(),
                    source: QuantitySource::Count,
                    estimated: false,
                },
                UsageLine {
                    class: busbar_contract::ids::MeterClassId::new("output"),
                    quantity: 9007199254740993u64.into(),
                    source: QuantitySource::KernelFrames { factor: 7 },
                    estimated: true,
                },
            ],
            tier_bp: 10000,
            fee_count: 1,
            rate_card_version: Some([0x4a; 20]),
            bucket_chain_ref: "a|b".into(),
        },
        controls: Controls {
            hooks_applied: vec![
                HookApplied {
                    hook: busbar_contract::kept::Text::fixed("first"),
                    head: HookHead::Modify,
                    failed: false,
                },
                HookApplied {
                    hook: busbar_contract::kept::Text::fixed("second"),
                    head: HookHead::Veto,
                    failed: true,
                },
            ],
            children: vec![UnitKey::new(11), UnitKey::new(12)],
            ..Controls::default()
        },
        correlation_hash: None,
        unit: busbar_kernel_audit::UnitFacts::default(),
        chained_ms: 0,
        seq: 1,
        prev_hash: String::new(),
        recipe: Recipe::V8,
        hash: String::new(),
        signature: None,
        key_id: None,
    };
    record.chained_ms = 1_700_000_000_123;
    record.hash = AuditChain::digest_of(&record);
    let records = vec![record];
    let mut range: Value =
        json::parse_value(busbar_kernel_audit::expose::range_body(&records, 1, 1).as_bytes())
            .unwrap();
    assert_eq!(
        range["recipe"], LINK_RECIPE,
        "the range names the link recipe"
    );
    assert_eq!(range["signature_domain"], busbar_kernel_audit::STAMP_DOMAIN);
    assert_eq!(range["records"][0]["recipe"], LINK_RECIPE);
    assert_eq!(
        range["records"][0]["prev_hash"], "",
        "genesis is the empty text"
    );
    let report = verify(&keys(), &range, None).unwrap();
    assert!(
        report["result"].is_null(),
        "no page stamp, no authentication"
    );
    assert_eq!(
        report["unauthenticated_tail"],
        json::json!({"from": 1, "to": 1})
    );

    // The covering stamp verifies, and an edit breaks it.
    let (notary, _) = signer()
        .into_grants(busbar_kernel_audit::LiveSigner::SameAsBootstrap)
        .unwrap();
    let stamp = busbar_kernel_audit::Notary::new(notary)
        .sign_stamp(busbar_kernel_audit::Stamp {
            node: u64::MAX,
            from: 1,
            to: 1,
            fingerprint: busbar_kernel_audit::Fingerprint::from_hex(&records[0].hash).unwrap(),
            kind: busbar_kernel_audit::StampKind::Live,
            sealer: u64::MAX,
            host: "host-a".into(),
            every: 1000,
            stamped_ms: 1_700_000_000_124,
            down_from_ms: 0,
            down_to_ms: 0,
            crypto: String::new(),
            sig_alg: String::new(),
            key_id: String::new(),
            key_cert: 0,
            signature: Vec::new(),
        })
        .unwrap();
    range["stamps"] = json::json!([json::parse_value(
        busbar_kernel_audit::expose::stamp_json(Some(2), &stamp).as_bytes()
    )
    .unwrap()]);
    let report = verify(&keys(), &range, None).unwrap();
    assert_eq!(report["result"], "signed-consistent-window");
    assert_eq!(report["authenticated_records"], 1);
    assert_eq!(report["all_requested_records_authenticated"], true);
    for (member, value) in [
        ("destination", json::json!("μ|é")),
        ("incarnation", json::json!("0")),
        ("linked_ms", json::json!("1700000000122")),
    ] {
        let mut edited = range.clone();
        edited["records"][0][member] = value;
        assert!(verify(&keys(), &edited, None).is_err(), "{member}");
    }
}

#[test]
fn a_signed_window_does_not_claim_external_anchoring_or_freshness() {
    let (keys, mut range, head) = chain();
    range["from"] = json::json!(2);
    range["records"].as_array_mut().unwrap().remove(0);
    let report = verify(&keys, &range, None).unwrap();
    assert_eq!(report["result"], "signed-consistent-window");
    assert_eq!(report["trusted_terminal_head"], false);
    assert_eq!(report["source_anchor_is_external_trust"], false);
    assert_eq!(report["freshness_verified"], false);
    assert_eq!(report["starts_at_genesis"], false);
    let anchored = verify(&keys, &range, Some(&head)).unwrap();
    assert_eq!(anchored["result"], "complete-through-trusted-head");
    assert_eq!(anchored["starts_at_genesis"], false);
}

#[test]
fn tamper_deletion_reorder_and_broken_link_are_refused() {
    let (keys, range, _) = chain();
    let mut tamper = range.clone();
    tamper["records"][1]["op_class"] = json::json!("changed");
    assert!(verify(&keys, &tamper, None).is_err());
    let mut deletion = range.clone();
    deletion["records"].as_array_mut().unwrap().remove(1);
    assert!(verify(&keys, &deletion, None).is_err());
    let mut reorder = range.clone();
    reorder["records"].as_array_mut().unwrap().swap(1, 2);
    assert!(verify(&keys, &reorder, None).is_err());
    let mut link = range;
    link["records"][1]["prev_hash"] = json::json!("00".repeat(32));
    sign(&mut link["records"][1]);
    assert!(verify(&keys, &link, None).is_err());
}

#[test]
fn incomplete_fetch_is_not_reported_as_tampering() {
    let (keys, mut range, _) = chain();
    range["records"].as_array_mut().unwrap().pop();
    assert_eq!(
        verify(&keys, &range, None).unwrap_err(),
        "the requested fetch is incomplete or contains extra records"
    );
    range["records"] = json::json!([]);
    assert!(verify(&keys, &range, None).is_err());
}

#[test]
fn a_rewritten_truncation_envelope_needs_an_independently_retained_head() {
    let (keys, mut range, trusted) = chain();
    range["records"].as_array_mut().unwrap().pop();
    range["to"] = json::json!(2);
    range["anchor"] = head(&range["records"][1])["head"].clone();
    assert!(verify(&keys, &range, None).is_ok());
    assert!(verify(&keys, &range, Some(&trusted)).is_err());
}

#[test]
fn a_resigned_rewrite_cannot_match_the_retained_terminal_head() {
    let (keys, mut range, trusted) = chain();
    range["records"][2]["op_class"] = json::json!("rewritten");
    sign(&mut range["records"][2]);
    range["anchor"] = head(&range["records"][2])["head"].clone();
    assert!(verify(&keys, &range, None).is_ok());
    assert!(verify(&keys, &range, Some(&trusted)).is_err());
}

#[test]
fn wrong_key_bad_signature_unsigned_and_forged_anchor_metadata_are_refused() {
    let (keys, range, trusted) = chain();
    assert!(verify(&other_keys(), &range, None).is_err());
    let mut altered = range.clone();
    altered["records"][0]["signature"] = json::json!("00".repeat(64));
    assert!(verify(&keys, &altered, None).is_err());
    altered["records"][0]["signature"] = Value::new();
    assert!(verify(&keys, &altered, None).is_err());
    let mut altered = range.clone();
    altered["anchor"]["wall"] = json::json!(1);
    assert!(verify(&keys, &altered, None).is_err());
    let mut altered = trusted;
    altered["head"]["seq"] = json::json!(2);
    assert!(verify(&keys, &range, Some(&altered)).is_err());
}

#[test]
fn unknown_versions_domains_algorithms_and_key_identifiers_are_refused() {
    let (keys, range, _) = chain();
    for member in ["recipe", "signature_domain", "algorithm"] {
        let mut bad = range.clone();
        bad[member] = json::json!("unknown");
        assert!(verify(&keys, &bad, None).is_err());
    }
    let mut bad = range.clone();
    bad["records"][0]["recipe"] = json::json!("busbar.audit.digest.v99");
    assert!(verify(&keys, &bad, None).is_err());
    let mut bad = keys;
    bad["items"][0]["key_id"] = json::json!("00".repeat(8));
    assert!(verify(&bad, &range, None).is_err());
}

#[test]
fn malformed_numbers_group_counts_and_genesis_are_refused() {
    let (keys, range, _) = chain();
    for value in [
        json::json!(7),
        json::json!("07"),
        json::json!("+7"),
        json::json!("18446744073709551616"),
    ] {
        let mut bad = range.clone();
        bad["records"][0]["node"] = value;
        assert!(verify(&keys, &bad, None).is_err());
    }
    let mut bad = range.clone();
    bad["records"][0]["children_count"] = json::json!("1");
    assert!(verify(&keys, &bad, None).is_err());
    let mut bad = range;
    bad["records"][0]["prev_hash"] = json::json!("00".repeat(32));
    sign(&mut bad["records"][0]);
    assert!(verify(&keys, &bad, None).is_err());
}

#[test]
fn a_window_signed_across_a_trusted_key_rotation_verifies() {
    let (mut keys, mut range, _) = chain();
    let rotated = AuditSigningKey::from_seed(&[44; 32]);
    keys["items"].as_array_mut().unwrap().push(json::json!({
        "key_id": rotated.key_id(),
        "algorithm": SIGNATURE_ALGORITHM,
        "public_key": rotated.public_key_hex(),
    }));
    for index in 1..3 {
        range["records"][index]["prev_hash"] = range["records"][index - 1]["hash"].clone();
        sign_with(&mut range["records"][index], &rotated);
    }
    let trusted = head(&range["records"][2]);
    range["anchor"] = trusted["head"].clone();
    assert!(verify(&keys, &range, Some(&trusted)).is_ok());
}

#[test]
fn absent_or_weak_trusted_keys_cannot_authenticate_a_range() {
    let (keys, range, _) = chain();
    let mut bad = keys.clone();
    bad["items"] = json::json!([]);
    assert!(verify(&bad, &range, None).is_err());
    bad = keys.clone();
    bad["items"][0]["public_key"] = json::json!(format!("01{}", "00".repeat(31)));
    assert!(verify(&bad, &range, None).is_err());
    bad = keys;
    let duplicate = bad["items"][0].clone();
    bad["items"].as_array_mut().unwrap().push(duplicate);
    assert!(verify(&bad, &range, None).is_err());
}

#[test]
fn file_options_run_offline_and_refuse_missing_or_repeated_trust_inputs() {
    struct Files(std::path::PathBuf);
    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let files = Files(std::env::temp_dir().join(format!(
        "busbar-audit-verify-{}-{unique}",
        std::process::id()
    )));
    std::fs::create_dir(&files.0).unwrap();
    let (keys, range, head) = chain();
    for (name, body) in [("keys", keys), ("range", range), ("head", head)] {
        std::fs::write(files.0.join(name), json::to_vec(&body).unwrap()).unwrap();
    }
    let args = vec![
        "--keys".into(),
        files.0.join("keys").into_os_string(),
        "--range".into(),
        files.0.join("range").into_os_string(),
        "--trusted-head".into(),
        files.0.join("head").into_os_string(),
    ];
    let report = crate::run(args.clone()).unwrap();
    assert_eq!(report["result"], "complete-through-trusted-head");
    let mut duplicate = args.clone();
    duplicate.extend(["--keys".into(), files.0.join("keys").into_os_string()]);
    assert!(crate::run(duplicate).is_err());
    assert!(crate::run(args[2..].to_vec()).is_err());
    std::fs::write(files.0.join("range"), b"not JSON").unwrap();
    assert!(crate::run(args).is_err());
}

#[test]
fn keyed_recipe_rejects_noncanonical_presence_and_key_spelling() {
    let (_, range, _) = chain();
    let mut record = range["records"][0].clone();
    record["recipe"] = json::json!(DIGEST_RECIPE_V7);
    for (present, key) in [
        ("0", "".to_string()),
        ("1", "00".repeat(20)),
        ("1", "4a".repeat(20)),
    ] {
        record["rate_card_key_present"] = json::json!(present);
        record["rate_card_version"] = json::json!(key);
        assert!(record_digest(&record).is_ok());
    }
    for (present, key) in [
        ("01", "".to_string()),
        ("2", "00".repeat(20)),
        ("0", "00".repeat(20)),
        ("1", "".to_string()),
        ("1", "A0".repeat(20)),
        ("1", "0".repeat(39)),
        ("1", "0".repeat(41)),
        ("1", "é".repeat(20)),
    ] {
        record["rate_card_key_present"] = json::json!(present);
        record["rate_card_version"] = json::json!(key);
        assert!(record_digest(&record).is_err());
    }
}

#[test]
fn an_exact_quantity_chain_verifies_and_a_noncanonical_quantity_is_refused() {
    let (keys, mut range, _) = chain();
    let mut previous = String::new();
    for index in 0..3 {
        let record = &mut range["records"][index];
        record["rate_card_key_present"] = json::json!("0");
        record["rate_card_version"] = json::json!("");
        record["prev_hash"] = json::json!(previous);
        record["lines_count"] = json::json!("1");
        record["lines"] = json::json!([{
            "class": "input",
            "quantity": if index == 1 { "27.5" } else { "27" },
            "source": "Count",
            "estimated": "0"
        }]);
        sign(record);
        record["hash"].as_str().unwrap().clone_into(&mut previous);
    }
    let trusted = head(&range["records"][2]);
    range["anchor"] = trusted["head"].clone();
    assert_eq!(verify(&keys, &range, Some(&trusted)).unwrap()["records"], 3);
    let original = range["records"][0].clone();
    range["records"][1]["lines"][0]["quantity"] = json::json!("27.50");
    assert_eq!(
        record_digest(&range["records"][1]).unwrap_err(),
        "noncanonical exact audit quantity"
    );
    assert_eq!(range["records"][0], original);
}

fn link_records(recipe: busbar_kernel_audit::Recipe) -> Vec<busbar_kernel_audit::AuditRecord> {
    use busbar_contract::caps::{Outcome, UnitKey};
    use busbar_kernel_audit::{
        Attempt, AttemptOutcome, AuditRecord, Controls, FinishClass, OpClassId, OutcomeFacts,
        QuantitySource, Recipe, RecordFacts, Subject, UnitFacts, Usage, UsageLine, What,
    };
    let mut records = Vec::new();
    let mut previous = String::new();
    for seq in 1..=2u64 {
        let mut record = AuditRecord {
            subject: Subject::principal("key-1"),
            what: What {
                unit_key: UnitKey::new(seq),
                incarnation: 3,
                op_class: OpClassId::new("chat.completion"),
                destination: Some(busbar_contract::kept::Text::fixed("pools-lane")),
                parent: None,
                pre_hook_head: None,
                post_hook_head: None,
            },
            wall: 1_700_000_000,
            mono: seq,
            node: 9,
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
                lines: vec![UsageLine {
                    class: busbar_contract::ids::MeterClassId::new("input"),
                    quantity: busbar_contract::Count::parse(if seq == 1 { "27" } else { "27.5" })
                        .unwrap(),
                    source: QuantitySource::Count,
                    estimated: false,
                }],
                tier_bp: 10_000,
                fee_count: 1,
                rate_card_version: Some([0x4a; 20]),
                bucket_chain_ref: String::new(),
            },
            controls: Controls::default(),
            correlation_hash: None,
            unit: UnitFacts {
                billing: None,
                wall_ms: 1_700_000_000_250,
                attribution: busbar_kernel_audit::attribution("team", "default", "acme"),
                boot_nonce: [0xab; 16],
                status: 200,
                ttft_us: 1_500,
                total_us: 9_000,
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
                        us: 0,
                    }),
                    None,
                    None,
                ],
                attempts_total: 2,
                records: RecordFacts::default(),
                delivery: None,
                minted_via: None,
                delegate: None,
            },
            chained_ms: 1_700_000_000_000 + seq,
            seq,
            prev_hash: previous.clone(),
            recipe: recipe.clone(),
            hash: String::new(),
            signature: None,
            key_id: None,
        };
        // The first record seals its delivery with no records tail: the delivery tail alone.
        if seq == 1 {
            record.unit.delivery =
                busbar_kernel_audit::DeliveryFacts::new("part", Some("caller_gone"), 42);
            assert!(record.unit.delivery.is_some());
            // And was admitted on a credential core's issuer minted: the minted-via tail, last.
            record.unit.minted_via = Some(busbar_kernel_audit::MintedVia {
                issuer: busbar_contract::kept::Text::fixed("issuer"),
                client: busbar_contract::kept::Text::fixed("client-1"),
            });
            // And was admitted on a delegated token: the delegate tail, after the minted-via tail.
            record.unit.delegate = Some(busbar_kernel_audit::DelegateFacts {
                id: "dt_child".into(),
                chain: vec!["dt_parent".into()],
                exp: 1_700_000_900,
                audience: Some("urn:test:bound".into()),
                ceiling: Some(5_000_000),
                scope_digest: [0x5c; 32],
            });
        }
        // The second record keeps `records.user` and `records.labels`: the optional tail.
        if seq == 2 {
            record.unit.records = RecordFacts {
                user: Some("u_00112233445566778899aabbccddeeff".into()),
                labels: vec![(std::sync::Arc::from("x-team"), "payments".into())],
            };
        }
        if recipe == Recipe::V9 {
            use busbar_kernel_audit::record::billing::{
                BillingDisposition, BillingEra, BillingFacts, FeeState, LogicalFee, LogicalRequest,
                PartitionedBillingV1, SessionOrigin,
            };
            let era = BillingEra {
                effective_from: 17,
                entry_id: Some([1; 12]),
            };
            record.usage.lines.clear();
            record.unit.billing = Some(
                PartitionedBillingV1::new(BillingFacts {
                    revision: 1,
                    request_member_group: "p\u{1f}original".into(),
                    routing_generation: 3,
                    era,
                    session_origin: SessionOrigin {
                        instance: "p".into(),
                        lane: "p\u{1f}".into(),
                        provider: None,
                    },
                    logical_request: LogicalRequest::HostOrigin,
                    fee: LogicalFee {
                        state: FeeState::Charged,
                        lane: None,
                        era,
                    },
                    disposition: BillingDisposition::End,
                    far_end_answered: false,
                    caller_bytes_committed: false,
                    final_target: None,
                    partitions: Vec::new(),
                })
                .unwrap(),
            );
        }
        record.hash = AuditChain::digest_of(&record);
        previous.clone_from(&record.hash);
        records.push(record);
    }
    records
}

/// A LINK RANGE VERIFIES AGAINST THE PUBLISHED LINK PAGE (`docs/audit-link-v1.md`) UNDER ITS
/// COVERING STAMP: an outside verifier recomputes every line from the page's field table, the
/// attempts group and the records tail included; the covering stamp verifies, and an edit breaks
/// it.
#[test]
fn v7_records_verify_against_the_published_page() {
    let records = link_records(busbar_kernel_audit::Recipe::V8);
    let mut range: Value =
        json::parse_value(busbar_kernel_audit::expose::range_body(&records, 1, 2).as_bytes())
            .unwrap();
    assert_eq!(range["recipe"], LINK_RECIPE);
    assert_eq!(range["records"][1]["recipe"], LINK_RECIPE);
    let (notary, _) = signer()
        .into_grants(busbar_kernel_audit::LiveSigner::SameAsBootstrap)
        .unwrap();
    let stamp = busbar_kernel_audit::Notary::new(notary)
        .sign_stamp(busbar_kernel_audit::Stamp {
            node: 9,
            from: 1,
            to: 2,
            fingerprint: busbar_kernel_audit::Fingerprint::from_hex(&records[1].hash).unwrap(),
            kind: busbar_kernel_audit::StampKind::Live,
            sealer: 9,
            host: "host-a".into(),
            every: 1000,
            stamped_ms: 1_700_000_000_003,
            down_from_ms: 0,
            down_to_ms: 0,
            crypto: String::new(),
            sig_alg: String::new(),
            key_id: String::new(),
            key_cert: 0,
            signature: Vec::new(),
        })
        .unwrap();
    range["stamps"] = json::json!([json::parse_value(
        busbar_kernel_audit::expose::stamp_json(Some(3), &stamp).as_bytes()
    )
    .unwrap()]);
    let report = verify(&keys(), &range, None).unwrap();
    assert_eq!(report["records"], 2);
    assert_eq!(report["authenticated_records"], 2);

    assert!(
        range["records"][0].get("user_present").is_none(),
        "a record that keeps neither user nor labels frames no tail"
    );
    assert_eq!(
        range["records"][1]["user"],
        "u_00112233445566778899aabbccddeeff"
    );
    let mut tampered = range.clone();
    tampered["records"][1]["labels"][0]["value"] = json::json!("billing");
    assert!(
        verify(&keys(), &tampered, None).is_err(),
        "a label is digested"
    );
    let mut tampered = range.clone();
    tampered["records"][1]["user"] = json::json!("u_ffeeddccbbaa99887766554433221100");
    assert!(
        verify(&keys(), &tampered, None).is_err(),
        "the user is digested"
    );
    let mut stripped = range.clone();
    let second = stripped["records"][1].as_object_mut().unwrap();
    for member in ["user_present", "user", "labels_count", "labels"] {
        second.remove(&member);
    }
    assert!(
        verify(&keys(), &stripped, None).is_err(),
        "the records tail cannot be dropped"
    );

    assert_eq!(range["records"][0]["delivery_state"], "part");
    assert_eq!(range["records"][0]["delivery_reason"], "caller_gone");
    assert_eq!(range["records"][0]["delivery_body_bytes"], "42");
    assert!(
        range["records"][1].get("delivery_state").is_none(),
        "a record that seals no delivery frames no delivery tail"
    );
    let mut tampered = range.clone();
    tampered["records"][0]["delivery_body_bytes"] = json::json!("43");
    assert!(
        verify(&keys(), &tampered, None).is_err(),
        "the delivered body bytes are digested"
    );
    let mut tampered = range.clone();
    tampered["records"][0]["delivery_state"] = json::json!("whole");
    assert!(
        verify(&keys(), &tampered, None).is_err(),
        "the delivery state is digested"
    );
    let mut stripped = range.clone();
    let first = stripped["records"][0].as_object_mut().unwrap();
    for member in ["delivery_state", "delivery_reason", "delivery_body_bytes"] {
        first.remove(&member);
    }
    assert!(
        verify(&keys(), &stripped, None).is_err(),
        "the delivery tail cannot be dropped"
    );

    assert_eq!(range["records"][0]["minted_via_issuer"], "issuer");
    assert_eq!(range["records"][0]["minted_via_client"], "client-1");
    assert!(
        range["records"][1].get("minted_via_issuer").is_none(),
        "a record admitted on no issued credential frames no minted-via tail"
    );
    let mut tampered = range.clone();
    tampered["records"][0]["minted_via_client"] = json::json!("client-2");
    assert!(
        verify(&keys(), &tampered, None).is_err(),
        "the client is digested"
    );
    let mut stripped = range.clone();
    let first = stripped["records"][0].as_object_mut().unwrap();
    for member in ["minted_via_issuer", "minted_via_client"] {
        first.remove(&member);
    }
    assert!(
        verify(&keys(), &stripped, None).is_err(),
        "the minted-via tail cannot be dropped"
    );

    assert_eq!(range["records"][0]["delegate"], "delegate");
    assert_eq!(range["records"][0]["delegate_id"], "dt_child");
    assert_eq!(
        range["records"][0]["delegate_chain"],
        json::json!(["dt_parent"])
    );
    assert!(
        range["records"][1].get("delegate").is_none(),
        "a record admitted on no delegated token frames no delegate tail"
    );
    for (member, value) in [
        ("delegate_id", json::json!("dt_other")),
        ("delegate_chain", json::json!(["dt_other"])),
        ("delegate_exp", json::json!("1700000901")),
        ("delegate_audience", json::json!("urn:test:other")),
        ("delegate_ceiling", json::json!("5000001")),
        ("delegate_scope_digest", json::json!("5d".repeat(32))),
    ] {
        let mut tampered = range.clone();
        tampered["records"][0][member] = value;
        assert!(
            verify(&keys(), &tampered, None).is_err(),
            "the delegate tail's {member} is digested"
        );
    }
    let mut stripped = range.clone();
    let first = stripped["records"][0].as_object_mut().unwrap();
    for member in [
        "delegate",
        "delegate_id",
        "delegate_chain_count",
        "delegate_chain",
        "delegate_exp",
        "delegate_audience_present",
        "delegate_audience",
        "delegate_ceiling_present",
        "delegate_ceiling",
        "delegate_scope_digest",
    ] {
        first.remove(&member);
    }
    assert!(
        verify(&keys(), &stripped, None).is_err(),
        "the delegate tail cannot be dropped"
    );

    let mut tampered = range.clone();
    tampered["records"][0]["attribution"] = json::json!("team\u{1f}default\u{1f}other");
    assert!(
        verify(&keys(), &tampered, None).is_err(),
        "the attribution is digested"
    );
    let mut tampered = range;
    tampered["records"][1]["attempts"][0]["outcome"] = json::json!("ok");
    assert!(
        verify(&keys(), &tampered, None).is_err(),
        "an attempt is digested"
    );
}

/// V9's published table must compose billing, delivery, minted-via and delegate facts in the
/// same order as the producer. Recompute both the delegated and ordinary line from that table.
#[test]
fn v9_billing_minted_via_and_delegate_verify_against_the_published_page() {
    let records = link_records(busbar_kernel_audit::Recipe::V9);
    let range: Value =
        json::parse_value(busbar_kernel_audit::expose::range_body(&records, 1, 2).as_bytes())
            .unwrap();
    for (index, record) in records.iter().enumerate() {
        assert_eq!(
            record_digest(&range["records"][index]).unwrap(),
            record.hash,
            "the published V9 table must digest every sealed tail"
        );
    }
    for (member, changed) in [
        ("minted_via_client", json::json!("client-2")),
        ("delegate_id", json::json!("dt_other")),
        ("billing_revision", json::json!("2")),
    ] {
        let mut forged = range["records"][0].clone();
        forged[member] = changed;
        assert_ne!(
            record_digest(&forged).unwrap(),
            records[0].hash,
            "V9 must bind {member}"
        );
    }
}

/// #315 step 4: `docs/audit-link-v1.md` is the link line's whole contract. The verifier checks a
/// link line by that page alone, and the page names no other recipe page.
#[test]
fn the_link_recipe_is_verified_from_its_own_page_alone() {
    assert!(
        recipe(LINK_RECIPE).unwrap() == LINK,
        "a link line verifies by its own page"
    );
    for stale in [
        "busbar.audit.digest.v",
        "audit-chain-digest-v",
        "audit.v7",
        "unsupported by that tool",
    ] {
        assert!(
            !LINK.contains(stale),
            "the link page still leans on {stale}"
        );
    }
    for field in [
        "`subject_tag`",
        "`attempts_total`",
        "`labels[].value`",
        "`linked_ms`",
        "`prev_hash`",
        "`busbar.audit.notary_delegation.record.v1`",
    ] {
        assert!(LINK.contains(field), "the link page does not state {field}");
    }
}

/// The node serves `/api/v1/admin/audit/keys` as a page: the envelope, the keys under `items`, and
/// `next_cursor`. The verifier takes that unmodified response; a page with more to fetch is not a
/// whole key set and is refused.
#[test]
fn the_served_audit_keys_response_is_the_trusted_key_input() {
    let built = keys();
    let mut served = json::json!({
        "recipe": built["recipe"].clone(),
        "signature_domain": built["signature_domain"].clone(),
        "algorithm": built["algorithm"].clone(),
        "items": [{
            "key_id": signer().key_id(),
            "algorithm": SIGNATURE_ALGORITHM,
            "public_key": signer().public_key_hex(),
        }],
        "next_cursor": null,
    });
    let (_, range, _) = chain();
    assert!(verify(&served, &range, None).is_ok());
    served["next_cursor"] = json::json!("audit-keys.next");
    assert!(
        verify(&served, &range, None).is_err(),
        "one page of several is not the key set"
    );
}

/// FORMATS2 (designer 1A-switch (a), FORMATS-PUBLISHED-NAMES: unreachable read arms go): no
/// 1.6.0 node publishes a record under the dev builds' digest recipes `v2`, `v4`, `v5`, `v6` (1.5.5
/// named no recipe), so the verifier has no arm for them; the selected-billing link recipe takes a
/// name no build wrote before (a dev build published `busbar.audit.link.v2`).
#[test]
fn retired_recipe_names_are_refused_and_the_billing_link_has_a_fresh_name() {
    for retired in [
        "busbar.audit.digest.v2",
        "busbar.audit.digest.v4",
        "busbar.audit.digest.v5",
        "busbar.audit.digest.v6",
        "busbar.audit.link.v2",
    ] {
        assert!(recipe(retired).is_err(), "{retired} still has a read arm");
    }
    for kept in [
        "busbar.audit.digest.v7",
        "busbar.audit.link.v1",
        "busbar.audit.billing_link.v1",
    ] {
        assert!(recipe(kept).is_ok(), "{kept} has no read arm");
    }
}
