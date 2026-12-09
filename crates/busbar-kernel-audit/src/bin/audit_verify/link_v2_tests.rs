// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `busbar.audit.billing_link.v1` (`Recipe::V9`) lines, as the node publishes them, checked from the outside
//! by `docs/audit-billing-link-v1.md` alone: the canonical hash over the billing tables, the page stamp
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

type ValueEdit = (&'static str, fn(&mut Value));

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
        selected_member_group: None,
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
            kind: TargetKind::Lane,
            instance: "p".into(),
            lane: "p\u{1f}model".into(),
            provider: Some("configured".into()),
            selected_member_group: Some("p\u{1f}selected".into()),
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
pub(super) fn line(unit_key: u64, attempts: u32) -> AuditRecord {
    AuditRecord {
        subject: Subject::principal("principal"),
        what: What {
            unit_key: UnitKey::new(unit_key),
            incarnation: u64::MAX,
            op_class: OpClassId::new("example.operation"),
            destination: Some(busbar_contract::kept::Text::fixed("p\u{1f}model")),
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
        chained_ms: 0,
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
            record.chained_ms = 1_700_000_000_000 + seq;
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

#[test]
fn a_link_v2_window_is_complete_through_a_trusted_stamp_head() {
    let lines = published();
    let stamp = page(&lines, 1, 2);
    let mut body = range(&lines, vec![stamp.clone()]);
    body["cover"] = json::json!([]);
    let head = json::json!({"recipe": LINK_RECIPE, "signature_domain": STAMP_DOMAIN,
        "algorithm": SIGNATURE_ALGORITHM, "next_seq": 3, "head": stamp});
    let report = verify(&keys(), &body, Some(&head)).unwrap();
    assert_eq!(report["result"], "complete-through-trusted-head");
}

/// The fingerprint binds every billing table, the records fields, the framed recipe and the
/// delivery tail: a rewrite of any of them, in a requested line or in the cover, is refused.
#[test]
fn a_link_v2_line_is_bound_by_its_billing_tables() {
    let lines = published();
    let body = range(&lines, vec![page(&lines, 1, 3)]);
    let rewrites: &[ValueEdit] = &[
        ("revision", |b| {
            b["records"][0]["billing_revision"] = json::json!("10")
        }),
        ("set", |b| {
            b["records"][0]["billing_request_set"] = json::json!("p\u{1f}other")
        }),
        ("resource", |b| {
            b["records"][1]["billing_partitions"][1]["resource"] = json::json!("resource-b")
        }),
        ("finality", |b| {
            b["records"][1]["billing_partitions"][2]["finality"] = json::json!("partial")
        }),
        ("high water", |b| {
            b["records"][0]["billing_classes"][1]["rate_high_water"] = json::json!("13")
        }),
        ("fee era", |b| {
            b["records"][0]["billing_fee_era_at"] = json::json!("20")
        }),
        ("label", |b| {
            b["records"][1]["labels"][0]["value"] = json::json!("changed")
        }),
        ("user", |b| b["records"][1]["user"] = json::json!("u_bob")),
        ("delivery", |b| {
            b["cover"][0]["delivery_body_bytes"] = json::json!("10")
        }),
    ];
    for &(name, rewrite) in rewrites {
        let mut tampered = body.clone();
        rewrite(&mut tampered);
        assert_eq!(
            verify(&keys(), &tampered, None).unwrap_err(),
            "a record does not hash to its published fields",
            "{name}"
        );
    }
    let mut tampered = body.clone();
    tampered["records"][0]["link_recipe"] = json::json!(LINK_RECIPE);
    assert!(verify(&keys(), &tampered, None).is_err(), "framed recipe");
    let mut tampered = body;
    tampered["records"][0]["recipe"] = json::json!(LINK_RECIPE);
    assert!(verify(&keys(), &tampered, None).is_err(), "relabelled line");
}

/// A billing_link.v1 line carries no signature: it is authenticated only by a checked page, never through
/// a legacy envelope, and its recipe never names an envelope.
#[test]
fn link_v2_lines_need_page_authority() {
    let lines = published();
    let report = verify(&keys(), &range(&lines, vec![]), None).unwrap();
    assert!(report["result"].is_null());
    assert_eq!(report["authenticated_records"], 0);

    let mut body = range(&lines, vec![]);
    body["recipe"] = json::json!(busbar_kernel_audit::DIGEST_RECIPE_V7);
    body["signature_domain"] = json::json!(SIGNATURE_DOMAIN);
    for index in 0..2 {
        let hash = text(&body["records"][index], "hash").unwrap().to_owned();
        body["records"][index]["signature"] = json::json!(signer().sign_digest(&hash));
        body["records"][index]["key_id"] = json::json!(signer().key_id());
    }
    assert!(verify(&keys(), &body, None).is_err(), "legacy envelope");

    let mut body = range(&lines, vec![page(&lines, 1, 3)]);
    body["recipe"] = json::json!(LINK_RECIPE_V2);
    assert!(
        verify(&keys(), &body, None).is_err(),
        "billing_link.v1 envelope"
    );
}

/// Every grammar rule of `docs/audit-billing-link-v1.md` refuses the whole line before its fingerprint is
/// compared, so a rehashed forgery the node could never seal is not accepted either.
#[test]
fn link_v2_grammar_refuses_lines_the_node_could_never_seal() {
    let layout = tailed_layout(LINK_V2).unwrap();
    let lines = published();
    let line = &lines[0];
    assert_eq!(link_v2::check(line, &layout), Ok(()));
    assert_eq!(link_v2::check(&lines[1], &layout), Ok(()));
    assert_eq!(link_v2::check(&lines[2], &layout), Ok(()));
    let edits: &[ValueEdit] = &[
        ("recipe", |l| l["link_recipe"] = json::json!(LINK_RECIPE)),
        ("lines", |l| l["lines_count"] = json::json!("1")),
        ("user flag", |l| l["user_present"] = json::json!("2")),
        ("absent user", |l| l["user"] = json::json!("u_x")),
        ("version", |l| l["billing_version"] = json::json!("2")),
        ("era absent", |l| {
            l["billing_era_entry_present"] = json::json!("0")
        }),
        ("era hex", |l| {
            l["billing_era_entry"] = json::json!("0101010101010101010101AA")
        }),
        ("fee state", |l| {
            l["billing_fee_state"] = json::json!("free")
        }),
        ("fee count", |l| l["fee_count"] = json::json!("0")),
        ("reason", |l| l["billing_reason"] = json::json!("why")),
        ("metered", |l| l["billing_metered"] = json::json!("0")),
        ("ordinal", |l| {
            l["billing_logical_preparation"] = json::json!("0")
        }),
        ("final target", |l| {
            l["billing_final_target"] = json::json!("2")
        }),
        ("session scope", |l| {
            l["billing_partitions"][0]["scope"] = json::json!("attempt")
        }),
        ("session lane", |l| {
            l["billing_partitions"][0]["lane"] = json::json!("p\u{1f}model")
        }),
        ("dispatch", |l| {
            l["billing_partitions"][1]["dispatch"] = json::json!("2")
        }),
        ("transport", |l| {
            l["billing_partitions"][1]["transport"] = json::json!("prepared")
        }),
        ("kind", |l| {
            l["billing_partitions"][1]["kind"] = json::json!("session")
        }),
        ("lane", |l| {
            l["billing_partitions"][1]["lane"] = json::json!("q\u{1f}model")
        }),
        ("set", |l| {
            l["billing_partitions"][1]["selected_set_present"] = json::json!("0")
        }),
        ("class name", |l| {
            l["billing_classes"][1]["class"] = json::json!("Input_tokens")
        }),
        ("class order", |l| {
            l["billing_classes"][2]["class"] = json::json!("a_tokens")
        }),
        ("billed estimate", |l| {
            l["billing_classes"][1]["billed_source"] = json::json!("estimated")
        }),
        ("selected slot", |l| {
            l["billing_classes"][2]["selected_count"] = json::json!("51")
        }),
        ("noncanonical", |l| {
            l["billing_classes"][0]["reported_count"] = json::json!("01")
        }),
        ("negative", |l| {
            l["billing_classes"][0]["rate_high_water"] = json::json!("-1")
        }),
        ("absent count", |l| {
            l["billing_classes"][0]["floor_count"] = json::json!("4")
        }),
        ("classes count", |l| {
            l["billing_classes_count"] = json::json!("2")
        }),
        ("row partition", |l| {
            l["billing_classes"][1]["partition"] = json::json!("0")
        }),
        ("too many partitions", |l| {
            let row = l["billing_partitions"][1].clone();
            l["billing_partitions"] = json::json!(vec![row; 258]);
        }),
    ];
    for &(name, edit) in edits {
        let mut edited = line.clone();
        edit(&mut edited);
        let refused = link_v2::check(&edited, &layout);
        assert!(refused.is_err(), "{name}");
        assert_ne!(
            refused,
            Err("a record does not hash to its published fields"),
            "{name}"
        );
    }
}

/// The page's field table is the producer's: a V9 line's fields, as the node visits them, are the
/// page's rows in the page's order and kinds.
#[test]
fn the_link_v2_page_is_the_producers_field_order() {
    use busbar_kernel_audit::FieldSink;
    struct Names(Vec<(&'static str, &'static str)>);
    impl FieldSink for Names {
        fn text(&mut self, name: &'static str, _: &str) {
            self.0.push((name, "text"));
        }
        fn text_fmt(&mut self, name: &'static str, _: std::fmt::Arguments<'_>) {
            self.0.push((name, "text"));
        }
        fn num(&mut self, name: &'static str, _: u64) {
            self.0.push((name, "number"));
        }
        fn bytes32(&mut self, name: &'static str, _: &[u8; 32]) {
            self.0.push((name, "bytes32"));
        }
    }
    assert!(recipe(LINK_RECIPE_V2).unwrap() == LINK_V2);
    let mut record = line(1, 2);
    record.unit.records.user = Some("u_alice".into());
    record
        .unit
        .records
        .labels
        .push((std::sync::Arc::from("x-team"), "support".into()));
    record.unit.delivery = DeliveryFacts::new("whole", None, 1);
    // Every optional tail the page lists, so the producer frames each of its rows: the minted-via
    // tail, then the delegate tail (A2-AUDIT).
    record.unit.minted_via = Some(busbar_kernel_audit::MintedVia {
        issuer: busbar_contract::kept::Text::fixed("issuer"),
        client: busbar_contract::kept::Text::fixed("client-1"),
    });
    record.unit.delegate = Some(busbar_kernel_audit::DelegateFacts {
        id: "dt_child".into(),
        chain: vec!["dt_parent".into()],
        exp: 1_700_000_900,
        audience: Some("urn:test:bound".into()),
        ceiling: Some(5_000_000),
        scope_digest: [0x5c; 32],
    });
    let mut names = Names(Vec::new());
    busbar_kernel_audit::visit_fields(&record, &mut names);
    let mut produced = Vec::new();
    for field in names.0 {
        if !produced.contains(&field) {
            produced.push(field);
        }
    }
    let page: Vec<(&str, &str)> = tailed_layout(LINK_V2)
        .unwrap()
        .into_iter()
        .map(|(name, kind, _)| {
            let kind = match kind {
                Kind::Text => "text",
                Kind::Number => "number",
                Kind::Bytes32 => "bytes32",
            };
            (name, kind)
        })
        .collect();
    assert_eq!(page.len(), 138);
    let listed: Vec<(&str, &str)> = page
        .iter()
        .copied()
        .filter(|field| produced.contains(field))
        .collect();
    assert_eq!(
        listed, produced,
        "the page lists the producer's fields in order"
    );
    for (name, _) in &page {
        assert!(
            ["lines[]", "hooks[]", "children[]", "attempts[]"]
                .iter()
                .any(|group| name.starts_with(group))
                || produced.iter().any(|(field, _)| field == name),
            "the producer never frames {name}"
        );
    }
}

/// One V9 line of node 21 with `attempts` committed attempts, as the node's range read publishes it.
fn published_line(attempts: u32) -> Value {
    let mut record = line(1, attempts);
    record.seq = 1;
    record.chained_ms = 1_700_000_000_001;
    record.hash = busbar_kernel_audit::digest_record(&record);
    let body: Value =
        json::parse_value(busbar_kernel_audit::expose::range_body(&[record], 1, 1).as_bytes())
            .unwrap();
    body["records"].as_array().unwrap().to_vec().remove(0)
}

/// The billing extension's size as the journal frames it: four bytes before each text, eight for each number.
fn extension_size(record: &Value, layout: &[(&str, Kind, Option<&str>)]) -> usize {
    let size = |value: &Value, kind: Kind| match kind {
        Kind::Number => 8,
        _ => 4 + value.as_str().unwrap().len(),
    };
    layout
        .iter()
        .filter(|(name, _, _)| name.starts_with("billing_"))
        .map(|&(name, kind, _)| match name.split_once("[]") {
            None => size(record.get(name).unwrap(), kind),
            Some((group, rest)) => {
                let key = rest.strip_prefix('.').unwrap();
                record
                    .get(group)
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| size(row.get(key).unwrap(), kind))
                    .sum()
            }
        })
        .sum()
}

/// Grow the identity texts of `line` by `extra` bytes in all, each staying within 4096 bytes.
fn pad(line: &mut Value, mut extra: usize) {
    let fill = |current: String, extra: &mut usize| {
        let add = 4096usize.saturating_sub(current.len()).min(*extra);
        *extra -= add;
        json::json!(format!("{current}{}", "x".repeat(add)))
    };
    let set = line["billing_request_set"].as_str().unwrap().to_owned();
    line["billing_request_set"] = fill(set, &mut extra);
    let rows = line["billing_partitions"].as_array().unwrap().len();
    for index in 1..rows {
        for key in ["lane", "provider", "selected_set", "resource"] {
            let current = line["billing_partitions"][index][key]
                .as_str()
                .unwrap()
                .to_owned();
            line["billing_partitions"][index][key] = fill(current, &mut extra);
        }
    }
    assert_eq!(extra, 0, "the line holds the padding");
}

/// LIM-ATTEMPTS (link_v2): a line of a session partition and 256 attempt partitions passes; a 257th attempt
/// is refused by name.
#[test]
fn attempts_in_link_v2_admits_n_and_refuses_n_plus_one() {
    let layout = tailed_layout(LINK_V2).unwrap();
    let full = published_line(256);
    assert_eq!(full["billing_partitions"].as_array().unwrap().len(), 257);
    assert_eq!(link_v2::check(&full, &layout), Ok(()));
    let mut over = full.clone();
    let mut rows = over["billing_partitions"].as_array().unwrap().to_vec();
    rows.push(rows[256].clone());
    over["billing_partitions"] = json::json!(rows);
    assert_eq!(
        link_v2::check(&over, &layout),
        Err("a billing_link.v1 line keeps more partitions than its bound")
    );
}

/// LIM-ID_BYTES (link_v2): an identity of 4096 bytes passes, 4097 is refused; the user text likewise.
#[test]
fn id_bytes_in_link_v2_admits_n_and_refuses_n_plus_one() {
    let layout = tailed_layout(LINK_V2).unwrap();
    let base = published()[0].clone();
    let group = |n: usize| {
        let mut edited = base.clone();
        edited["billing_request_set"] = json::json!("g".repeat(n));
        link_v2::check(&edited, &layout)
    };
    assert_eq!(group(4096), Ok(()));
    assert_eq!(
        group(4097),
        Err("a billing_link.v1 identity is empty or exceeds its bound")
    );
    let user = |n: usize| {
        let mut edited = base.clone();
        edited["user_present"] = json::json!("1");
        edited["user"] = json::json!("u".repeat(n));
        link_v2::check(&edited, &layout)
    };
    assert_eq!(user(4096), Ok(()));
    assert_eq!(user(4097), Err("a billing_link.v1 user exceeds its bound"));
}

/// LIM-BILLING_BYTES (link_v2): a billing extension of exactly 4,194,304 framed bytes passes, one byte more is
/// refused by name.
#[test]
fn billing_bytes_in_link_v2_admits_n_and_refuses_n_plus_one() {
    const LIMIT: usize = 4_194_304;
    let layout = tailed_layout(LINK_V2).unwrap();
    let base = published_line(256);
    let floor = extension_size(&base, &layout);
    let mut exact = base.clone();
    pad(&mut exact, LIMIT - floor);
    assert_eq!(extension_size(&exact, &layout), LIMIT);
    assert_eq!(link_v2::check(&exact, &layout), Ok(()));
    let mut over = base;
    pad(&mut over, LIMIT - floor + 1);
    assert_eq!(extension_size(&over, &layout), LIMIT + 1);
    assert_eq!(
        link_v2::check(&over, &layout),
        Err("the billing_link.v1 billing extension exceeds its bound")
    );
}
