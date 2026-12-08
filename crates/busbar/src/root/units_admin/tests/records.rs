// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 §3.3 (MR3): `GET /records`, the per-unit records feed.

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::JsonValueTrait as _;
use std::sync::{Arc, Mutex};

use busbar_contract::json::{self, Value};
use busbar_contract::plane::PlaneDeclaration;
use busbar_kernel_audit::{
    attribution, Audit, AuditChain, AuditInputs, AuditKeySet, AuditRecord, UnitFacts,
};

use crate::root::durability::tests::{audit_inputs, audit_pass, NativeFixture};
use crate::root::durability::{Durability, AUDIT_RING};
use crate::root::units_admin::records::{project, records_answer};
use crate::root::units_admin::{AuditView, NodeAudit};

const NODE: u64 = 0x0123_4567_89ab_cdef;

fn no_plane(_: &str) -> Option<PlaneDeclaration> {
    None
}

/// The fallback plane (the one an unqualified lane belongs to), declaring its records carry the
/// member that served them as `model` and the member the request named as `pool`.
fn fallback(key: &str) -> Option<PlaneDeclaration> {
    use busbar_contract::plane::{AttributeSource, RecordAttribute};
    const ATTRIBUTES: &[RecordAttribute] = &[
        RecordAttribute {
            name: "model",
            source: AttributeSource::Served,
        },
        RecordAttribute {
            name: "pool",
            source: AttributeSource::Named,
        },
    ];
    key.is_empty().then_some(PlaneDeclaration {
        key: "fallback-plane",
        fallback: true,
        config_section: "fallback-plane",
        scope_kinds: &[],
        subject_noun: "member",
        admin_noun: "member",
        audit_kind: "member",
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        price_optional: &[],
        billable_classes: &[],
        class_parents: &[],
        fee_units: &[],
        metric_families: &[],
        record_kinds: &[],
        required_config_sections: &[],
        trust_keys: &[],
        served_op_classes: &[],
        record_attributes: ATTRIBUTES,
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: busbar_contract::member_set::MemberSetWords::CORE,
        want_keys: &[],
    })
}

/// One unit sealed at `wall_ms`, under recipe v7's facts.
fn inputs_at(unit: u64, wall_ms: u64) -> AuditInputs {
    let mut inputs = audit_inputs(unit);
    inputs.wall = wall_ms / 1_000;
    inputs.unit = UnitFacts {
        wall_ms,
        attribution: attribution("team-a", "default", "acme"),
        boot_nonce: [0x5f; 16],
        ..UnitFacts::default()
    };
    inputs
}

/// A chain held in memory, read the way the node reads its own: windows of at most the ring.
struct Memory(Mutex<(AuditChain, Vec<AuditRecord>)>);

impl Memory {
    fn sealed(arrivals: impl IntoIterator<Item = u64>) -> Self {
        let memory = Memory(Mutex::new((AuditChain::new().sealing_as(NODE), Vec::new())));
        for wall_ms in arrivals {
            memory.seal(wall_ms);
        }
        memory
    }

    fn seal(&self, wall_ms: u64) -> AuditRecord {
        let mut held = self.0.lock().unwrap();
        let unit = held.0.next_seq();
        let record = held.0.seal(inputs_at(unit, wall_ms), &audit_pass());
        held.1.push(record.clone());
        record
    }
}

#[async_trait::async_trait]
impl AuditView for Memory {
    fn read(&self, take: &mut dyn FnMut(&AuditChain, Option<&[AuditRecord]>)) {
        let held = self.0.lock().unwrap();
        take(&held.0, Some(&held.1));
    }

    async fn read_window(
        &self,
        from: u64,
        to: u64,
        take: &mut (dyn for<'chain, 'records> FnMut(&'chain AuditChain, Option<&'records [AuditRecord]>)
                  + Send),
    ) {
        let held = self.0.lock().unwrap();
        let window: Vec<AuditRecord> = held
            .1
            .iter()
            .filter(|r| r.seq >= from && r.seq <= to)
            .take(AUDIT_RING)
            .cloned()
            .collect();
        take(&held.0, Some(&window));
    }

    fn keys(&self) -> AuditKeySet {
        AuditKeySet::new()
    }
}

async fn page(view: &dyn AuditView, query: &str) -> (u16, Value) {
    let answer = records_answer(view, &no_plane, &format!("/api/v1/admin/records{query}")).await;
    let body = json::parse_value(&answer.body).expect("the answer is JSON");
    (answer.status, body)
}

fn seqs(body: &Value) -> Vec<u64> {
    body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["seq"].as_str().unwrap().parse().unwrap())
        .collect()
}

/// Read the whole feed from `query`, following `next_cursor` until caught up.
async fn drain(view: &dyn AuditView, query: &str) -> Vec<u64> {
    let (status, mut body) = page(view, query).await;
    assert_eq!(status, 200, "{body}");
    let mut all = seqs(&body);
    for _ in 0..1_000 {
        if body["complete"] == true {
            return all;
        }
        let cursor = body["next_cursor"].as_str().expect("a cursor").to_string();
        let (status, next) = page(view, &format!("?limit=1000&cursor={cursor}")).await;
        assert_eq!(status, 200, "{next}");
        all.extend(seqs(&next));
        body = next;
    }
    panic!("the feed did not catch up");
}

#[tokio::test]
async fn records_no_cursor_starts_oldest() {
    let view = Memory::sealed((1..=5).map(|n| n * 1_000));
    let (status, body) = page(&view, "?limit=2").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        seqs(&body),
        vec![1, 2],
        "with no cursor the feed starts at the oldest"
    );
    assert_eq!(body["complete"], false);
    let cursor = body["next_cursor"].as_str().unwrap();
    assert_eq!(cursor, format!("rc1.{NODE:016x}.3"));
    let (_, body) = page(&view, &format!("?limit=2&cursor={cursor}")).await;
    assert_eq!(seqs(&body), vec![3, 4]);
    let cursor = body["next_cursor"].as_str().unwrap().to_string();
    let (_, body) = page(&view, &format!("?cursor={cursor}")).await;
    assert_eq!(seqs(&body), vec![5]);
    assert_eq!(body["complete"], true);
    assert_eq!(body["source"]["node_id"], format!("node_{NODE:016x}"));
}

#[tokio::test]
async fn records_feed_never_null_cursor() {
    let empty = Memory::sealed([]);
    let (status, body) = page(&empty, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(body["items"].as_array().unwrap().is_empty());
    assert_eq!(body["complete"], true, "an empty chain is caught up");
    assert_eq!(body["next_cursor"], format!("rc1.{NODE:016x}.1"));

    let view = Memory::sealed([1_000, 2_000]);
    let (_, body) = page(&view, "").await;
    assert_eq!(body["complete"], true);
    let cursor = body["next_cursor"]
        .as_str()
        .expect("a string when caught up");
    view.seal(3_000);
    let (_, body) = page(&view, &format!("?cursor={cursor}")).await;
    assert_eq!(
        seqs(&body),
        vec![3],
        "the caught-up cursor resumes at the next record"
    );
}

#[tokio::test]
async fn records_cursor_foreign_node() {
    let view = Memory::sealed([1_000]);
    let (status, body) = page(&view, "?cursor=rc1.00000000000000aa.1").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "invalid_request");
    assert_eq!(body["error"]["reason"], "cursor_mismatch");
    assert_eq!(
        body["error"]["details"]["cursor_node_id"],
        "node_00000000000000aa"
    );
    let (status, body) = page(&view, "?cursor=rc1.nonsense").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "invalid_request");
}

#[tokio::test]
async fn records_filters_exact() {
    // The sealed lane is unqualified: its `instance` is the fallback plane's root term, read off
    // the admitted plane's declaration since members retired the spelled `pools` key.
    bind_fallback_plane();
    let view = Memory::sealed((1..=6).map(|n| n * 1_000));
    let (_, body) = page(&view, "?key=pseudonym-3").await;
    assert_eq!(seqs(&body), vec![3], "key is exact");
    let (_, body) = page(&view, "?key=pseudonym").await;
    assert!(seqs(&body).is_empty(), "never a prefix match");
    let (_, body) = page(&view, "?outcome=completed&group=team-a&provider=acme&pool=").await;
    assert_eq!(
        body["error"]["code"], "invalid_request",
        "`pool` is not a filter"
    );
    let (_, body) = page(&view, "?outcome=completed&group=team-a&provider=acme").await;
    assert_eq!(seqs(&body), vec![1, 2, 3, 4, 5, 6]);
    let (_, body) = page(&view, "?outcome=refused").await;
    assert!(seqs(&body).is_empty());
    let (_, body) = page(&view, "?to_ms=3000").await;
    assert_eq!(seqs(&body), vec![1, 2], "to_ms bounds arrivals before it");
    let (_, body) = page(&view, "?target=upstream-a&instance=pools").await;
    assert_eq!(
        seqs(&body).len(),
        6,
        "target and instance from the sealed lane"
    );
    let (_, body) = page(&view, "?model=upstream-a").await;
    assert_eq!(
        body["error"]["code"], "invalid_request",
        "`model` is no core filter: the plane's facts are `attr.<name>`"
    );
    let (status, _) = page(&view, "?attr.model=upstream-a").await;
    assert_eq!(
        status, 400,
        "an attribute no registered plane declares is refused, never read as no filter"
    );
    let (status, _) = page(&view, "?attr.Model=upstream-a").await;
    assert_eq!(status, 400, "an attribute name is a declarable fact name");
    let (status, _) = page(&view, "?modle=upstream-a").await;
    assert_eq!(status, 400, "a mistyped filter never widens a read");
    let (status, _) = page(&view, "?limit=1001").await;
    assert_eq!(status, 400, "limit is at most 1000");
}

#[tokio::test]
async fn records_scan_bounded() {
    let bound = busbar_core_admin::v1::records::RECORDS_SCAN_BOUND;
    let view = Memory::sealed((1..=bound + 50).map(|n| n * 1_000));
    let wanted = format!("pseudonym-{}", bound + 20);
    let (status, body) = page(&view, &format!("?key={wanted}")).await;
    assert_eq!(status, 200, "{body}");
    assert!(seqs(&body).is_empty(), "nothing matched in the bound");
    assert_eq!(body["complete"], false);
    let cursor = body["next_cursor"].as_str().unwrap().to_string();
    assert_eq!(
        cursor,
        format!("rc1.{NODE:016x}.{}", bound + 1),
        "a short page continues"
    );
    let (_, body) = page(&view, &format!("?key={wanted}&cursor={cursor}")).await;
    assert_eq!(seqs(&body), vec![bound + 20]);
    assert_eq!(body["complete"], true);
}

#[tokio::test]
async fn records_scan_budget_includes_empty_windows() {
    let bound = busbar_core_admin::v1::records::RECORDS_SCAN_BOUND;
    let view = Memory::sealed((1..=bound + 1).map(|n| n * 1_000));
    view.0.lock().unwrap().1.retain(|row| row.seq == bound + 1);

    let (status, body) = page(&view, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(seqs(&body).is_empty());
    assert_eq!(body["complete"], false);
    let cursor = body["next_cursor"].as_str().unwrap();
    assert_eq!(cursor, format!("rc1.{NODE:016x}.{}", bound + 1));

    let (status, body) = page(&view, &format!("?cursor={cursor}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(seqs(&body), vec![bound + 1]);
    assert_eq!(body["complete"], true);
}

#[tokio::test]
async fn records_from_ms_seeks() {
    let bound = busbar_core_admin::v1::records::RECORDS_SCAN_BOUND;
    let view = Memory::sealed((1..=bound + 100).map(|n| n * 1_000));
    let from = (bound + 20) * 1_000;
    let (status, body) = page(&view, &format!("?from_ms={from}&limit=10")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        seqs(&body),
        ((bound + 20)..(bound + 30)).collect::<Vec<_>>(),
        "past more than the scan bound of older records, the first page is full"
    );
    let (_, body) = page(&view, &format!("?from_ms={}", from - 1)).await;
    assert_eq!(
        seqs(&body).first(),
        Some(&(bound + 20)),
        "the first arrival at or after"
    );
}

#[tokio::test]
async fn records_from_ms_seek_clock_step() {
    // A backward clock step at the sixth unit.
    let arrivals = [1, 2, 3, 4, 5, 3, 4, 6, 7, 8].map(|s| s * 1_000);
    let view = Memory::sealed(arrivals);
    let (status, body) = page(&view, "?from_ms=4000").await;
    assert_eq!(status, 200, "{body}");
    let got = seqs(&body);
    let first = *got.first().expect("a page");
    assert!(
        arrivals[(first - 1) as usize] >= 4_000,
        "the page starts at a boundary"
    );
    assert!(
        arrivals[(first - 2) as usize] < 4_000,
        "the record before it is earlier"
    );
    assert_eq!(
        got,
        (first..=10).collect::<Vec<_>>(),
        "nothing after it is dropped"
    );
}

#[tokio::test(start_paused = true)]
async fn records_wait_wakes() {
    let view = Memory::sealed([1_000]);
    let (status, body) = page(&view, "").await;
    assert_eq!(status, 200, "{body}");
    let cursor = body["next_cursor"].as_str().unwrap();
    let query = format!("?wait=20&cursor={cursor}");
    let read = page(&view, &query);
    tokio::pin!(read);
    assert!(
        futures::poll!(&mut read).is_pending(),
        "caught up before the new record"
    );

    view.seal(2_000);
    crate::root::durability::records_pulse().notify_waiters();
    let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(1), read)
        .await
        .expect("the pulse wakes the read before its wait expires");
    assert_eq!(status, 200, "{body}");
    assert_eq!(seqs(&body), vec![2], "the confirmed record wakes the wait");
}

#[tokio::test]
async fn records_wait_returns_expired_when_the_resume_position_is_retired() {
    let view = Memory::sealed([1_000]);
    let (_, first) = page(&view, "").await;
    let query = format!("?wait=20&cursor={}", first["next_cursor"].as_str().unwrap());
    let mut read = std::pin::pin!(page(&view, &query));
    tokio::select! {
        biased;
        _ = &mut read => panic!("a caught-up long poll should wait"),
        () = std::future::ready(()) => {}
    }
    view.seal(2_000);
    view.seal(3_000);
    view.0.lock().unwrap().1.retain(|record| record.seq >= 3);
    crate::root::durability::records_pulse().notify_waiters();

    let (status, body) = read.await;
    assert_eq!(status, 410, "{body}");
}

/// Admits the fallback plane: an unqualified (1.5.5) lane is served under its root term, read off
/// its declaration (the llm plane's image declares `pools`; test code may spell it).
fn bind_fallback_plane() {
    busbar_kernel::test_hooks::member_sets::bind(&[
        busbar_kernel::test_hooks::member_sets::Described {
            key: "records-fallback",
            fallback: true,
            root_term: "pools",
            words: busbar_contract::member_set::MemberSetWords {
                set: "pool",
                sets: "pools",
                member: "model",
                members: "models",
            },
            scope_kinds: &["pool"],
            member_paths: &["/models/*"],
            member_set_paths: &["/*"],
        },
    ]);
}

#[test]
fn a_v7_record_projects_its_sealed_attributes() {
    bind_fallback_plane();
    let view = Memory::sealed([1_700_000_000_250]);
    let v7 = view.0.lock().unwrap().1[0].clone();
    let known = |key: &str| {
        busbar_kernel::plane_driver::registry::plane_decls()
            .iter()
            .map(|decl| decl.declaration)
            .find(|decl| decl.key == key)
    };
    let (record, priceable) = project(&v7, &no_plane);
    assert_eq!(record.schema, "busbar.unit_record.v1");
    assert_eq!(record.arrived_at_ms, 1_700_000_000_250);
    assert_eq!(record.arrived_at_precision, "ms");
    assert_eq!(record.group.as_deref(), Some("team-a"));
    assert_eq!(record.provider.as_deref(), Some("acme"));
    assert_eq!(
        record.unit,
        Some(format!("node_{NODE:016x}.{}.1", "5f".repeat(16)))
    );
    assert_eq!(record.key.as_deref(), Some("pseudonym-1"));
    assert_eq!(record.target.as_deref(), Some("upstream-a"));
    assert!(
        record.attributes.is_empty(),
        "a record of no declared plane carries no attributes: {:?}",
        record.attributes
    );
    let (record, _) = project(&v7, &fallback);
    assert_eq!(
        record.attributes,
        [("model", "upstream-a"), ("pool", "default")]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .into(),
        "the declared attributes, by the plane's names: the served lane's subject and the \
         member the request named, from the sealed bytes"
    );
    assert_eq!(record.instance.as_deref(), Some("pools"));
    assert_eq!(
        record.kind, None,
        "an instance this node does not know has no kind"
    );
    assert!(record.timing.is_some());
    assert!(priceable.is_some(), "a keyed v7 record can be priced");
    let _ = project(&v7, &known);
}

#[tokio::test]
async fn records_survive_ring() {
    let fixture = NativeFixture::new(NODE).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let count = AUDIT_RING as u64 + 50;
    for unit in 1..=count {
        Durability::seal_unit(
            &book,
            inputs_at(unit, unit * 1_000),
            audit_pass(),
            &crate::root::durability::tests::token(),
        )
        .await
        .unwrap();
    }
    fixture.journal.flush().await.unwrap();
    let view = NodeAudit::new(Arc::clone(&book));
    let all = drain(&view, "?limit=1000").await;
    assert_eq!(
        all,
        (1..=count).collect::<Vec<_>>(),
        "older than the ring is read from the Store"
    );
}

fn card(output: f64) -> busbar_kernel_ledger::cost::RateCard {
    use busbar_kernel_ledger::cost::representable_nano_rate;
    crate::root::kernel::rate_card_from_config(
        [(
            "lane",
            [
                (
                    busbar_contract::test_units::UNIT_INPUT,
                    representable_nano_rate(0.0),
                ),
                (
                    busbar_contract::test_units::UNIT_OUTPUT,
                    representable_nano_rate(output),
                ),
                (
                    busbar_contract::test_units::UNIT_CACHE_READ,
                    representable_nano_rate(0.0),
                ),
                (
                    busbar_contract::test_units::UNIT_CACHE_WRITE,
                    representable_nano_rate(0.0),
                ),
            ],
        )],
        0,
        true,
    )
}

/// A RECORD PRICES BY THE RULE `/usage` PRICES ITS ROW BY (ADMIN-API-1.6 §3.2, through the one
/// `price_era`): its sealed entry, voided or not, with a later amendment that prices the day's
/// instant applied; voiding the amendment reverts it, and voiding the original changes nothing.
#[test]
fn records_price_through_amendments_and_voids() {
    use busbar_core_admin::v1::records::UnitRecord;
    use busbar_kernel_ledger::cost::{Author, History, PriceEntryDraft};
    let mut history = History::new();
    history.append(PriceEntryDraft {
        effective_from: 0,
        effective_until: None,
        rate_card: card(1.0),
        appended_at: 0,
        author: Author::Config { policy_epoch: 0 },
    });
    let original = history.entries()[0].key();
    let arrived = 1_700_000_005_000;
    let mut inputs = inputs_at(1, arrived);
    inputs.what.destination = Some("lane".into());
    inputs.usage.rate_card_version = Some(original.0);
    inputs.usage.fee_count = 0;
    inputs.usage.lines = vec![busbar_kernel_audit::UsageLine {
        class: busbar_contract::ids::MeterClassId::new(busbar_contract::test_units::UNIT_OUTPUT),
        quantity: 1_000u64.into(),
        source: busbar_contract::caps::QuantitySource::Count,
        estimated: false,
    }];
    let record = AuditChain::new()
        .sealing_as(NODE)
        .seal(inputs, &audit_pass());
    let priced = |history: &History| -> UnitRecord {
        let (mut unit, input) = project(&record, &no_plane);
        crate::root::units_admin::records::price(
            &mut unit,
            input.expect("a keyed record"),
            &history.current(),
        );
        unit
    };
    let spend = |unit: &UnitRecord| -> f64 {
        unit.spend_micros
            .as_deref()
            .expect("priced")
            .parse()
            .unwrap()
    };
    let before = priced(&history);
    assert!(before.priced);
    assert_eq!(before.priced_by, Some(original.hex()));
    assert!(spend(&before) > 0.0);

    history.append(PriceEntryDraft {
        effective_from: arrived / 86_400_000 * 86_400_000,
        effective_until: None,
        rate_card: card(2.0),
        appended_at: arrived + 60_000,
        author: Author::Amend {
            reason_hash: [7; 32],
        },
    });
    let amendment = history
        .entries()
        .iter()
        .find(|entry| matches!(entry.author(), Author::Amend { .. }))
        .expect("the amendment")
        .key();
    let amended = priced(&history);
    assert_eq!(
        amended.priced_by,
        Some(amendment.hex()),
        "the back-dated amendment prices it"
    );
    assert_eq!(spend(&amended), 2.0 * spend(&before));

    let _ = history.void(&amendment);
    assert_eq!(priced(&history), before, "voiding the amendment reverts it");
    let _ = history.void(&original);
    assert_eq!(
        priced(&history).spend_micros,
        before.spend_micros,
        "a voided original still prices the units sealed against it"
    );
}

fn hook_row(
    name: &'static str,
    head: busbar_kernel_audit::HookHead,
    failed: bool,
) -> busbar_kernel_audit::HookApplied {
    busbar_kernel_audit::HookApplied {
        hook: busbar_contract::kept::Text::fixed(name),
        head,
        failed,
    }
}

/// One sealed record ended as `outcome`, with `hooks` as the hook rows it sealed, projected.
fn reason_after(
    outcome: busbar_contract::caps::Outcome,
    hooks: Vec<busbar_kernel_audit::HookApplied>,
) -> Option<busbar_core_admin::v1::records::UnitReason> {
    let mut record = Memory::sealed([1_700_000_000_250]).0.lock().unwrap().1[0].clone();
    record.outcome.unit_end = outcome;
    record.outcome.step = outcome.step();
    record.controls.hooks_applied = hooks;
    project(&record, &no_plane).0.reason
}

/// A hook veto names the hook and the reason, and opened no money (PROOF-085): the node's own
/// refusal path, sealed on a real book, leaves no native unit open in any money seam and seals no
/// amount, no fee, no hold and no settlement; `/records` serves the same nothing.
#[tokio::test]
async fn a_unit_a_hook_vetoed_names_the_hook_and_the_reason() {
    use busbar_contract::caps::{ReasonCode, StepName};
    use busbar_kernel_audit::HookHead::{Pass, Veto};
    let fixture = NativeFixture::new(NODE).await;
    let book = Arc::new(Mutex::new(fixture.book().await));
    let node = crate::root::plane_node::Node::new();
    node.bind_book(Arc::clone(&book));
    assert_eq!(node.native_open_unit_count(), 0, "nothing open before");
    node.core_audit()
        .count_refusal("listen", StepName::Approve, ReasonCode::HookVeto, 403);
    node.flush_cores()
        .await
        .expect("the flush commits the veto's line");

    assert!(
        node.native_open_units().is_empty(),
        "the veto opened no unit in any money seam"
    );
    assert_eq!(node.native_open_unit_count(), 0, "and none is left open");
    let mut record = {
        let held = book.lock().unwrap();
        let records = held.audit_records();
        assert_eq!(records.len(), 1, "one line for the veto: {records:?}");
        records[0].clone()
    };
    assert!(
        record.usage.lines.is_empty(),
        "the veto sealed no amount: {:?}",
        record.usage.lines
    );
    assert_eq!(record.usage.fee_count, 0, "and no fee");
    assert_eq!(record.controls.hold_ref, None, "no hold was opened");
    assert_eq!(record.controls.settle_ref, None, "nothing was settled");
    assert!(record.unit.billing.is_none(), "no billing facts");

    // The hook rows the refusal's custody holds, as `/records` reads them beside the record.
    record.controls.hooks_applied = vec![
        hook_row("audit-tap", Pass, false),
        hook_row("pii-guard", Veto, false),
    ];
    let (served, priceable) = project(&record, &no_plane);
    let reason = served.reason.expect("a refused unit carries a reason");
    assert_eq!(reason.code, "hook_veto");
    assert_eq!(reason.class, "policy");
    assert_eq!(reason.stage, Some("approve"));
    assert_eq!(reason.hook.as_deref(), Some("pii-guard"));
    assert_eq!(served.outcome, "refused");
    assert!(
        served.usage.classes.is_empty(),
        "no usage is served: {:?}",
        served.usage.classes
    );
    assert_eq!(served.usage.fee_count, 0, "no fee is served");
    assert!(served.billing.is_none(), "no billing is served");
    assert_eq!(served.spend_micros, None, "no spend is served");
    assert!(!served.priced);
    assert!(
        !matches!(
            priceable,
            Some(crate::root::units_admin::records::Priceable::Selected(_))
        ),
        "no selected billing to price"
    );
}

#[test]
fn a_unit_refused_by_something_else_has_a_reason_and_no_hook() {
    use busbar_contract::caps::{Outcome, ReasonCode, StepName};
    use busbar_kernel_audit::HookHead::Pass;
    // A hook ran and let it through; the door refused it.
    let reason = reason_after(
        Outcome::Refused(StepName::Admit, ReasonCode::OverBudget),
        vec![hook_row("pii-guard", Pass, false)],
    )
    .expect("a refused unit carries a reason");
    assert_eq!(reason.code, "over_budget");
    assert_eq!(reason.hook, None);
    let reason = reason_after(
        Outcome::Refused(StepName::Authenticate, ReasonCode::Unauthenticated),
        Vec::new(),
    )
    .expect("a refused unit carries a reason");
    assert_eq!(reason.code, "unauthenticated");
    assert_eq!(reason.hook, None);
}

#[test]
fn an_allowed_unit_shows_neither_reason_nor_hook() {
    use busbar_contract::caps::Outcome;
    use busbar_kernel_audit::HookHead::Pass;
    assert_eq!(
        reason_after(Outcome::Completed, vec![hook_row("pii-guard", Pass, false)]),
        None
    );
}

#[test]
fn the_hook_name_is_served_only_inside_a_reason() {
    use busbar_contract::caps::{Outcome, ReasonCode, StepName};
    use busbar_kernel_audit::HookHead::Veto;
    let mut record = Memory::sealed([1_700_000_000_250]).0.lock().unwrap().1[0].clone();
    record.outcome.unit_end = Outcome::Refused(StepName::Approve, ReasonCode::HookVeto);
    record.controls.hooks_applied = vec![hook_row("pii-guard", Veto, false)];
    let body = busbar_contract::json::to_string(&project(&record, &no_plane).0).unwrap();
    let body = json::parse_value(body.as_bytes()).unwrap();
    assert_eq!(body["reason"]["hook"].as_str(), Some("pii-guard"));
    record.outcome.unit_end = Outcome::Completed;
    let body = busbar_contract::json::to_string(&project(&record, &no_plane).0).unwrap();
    assert!(
        !body.contains("pii-guard"),
        "an allowed unit names no hook: {body}"
    );
}

/// RED (OAC-10-N4, OAUTH-CORE S14): `/records` names the client a core-issued token was minted
/// for, from the record's own sealed bytes: `minted_via` is `{issuer, client}` when the record seals
/// the minted-via tail, and null on every record that does not. The body carries the tail as
/// docs/audit-chain-digest-v7.md frames it: an empty records tail, the text `minted_via`, then the
/// issuing provider and the client.
#[test]
fn records_name_the_client_a_core_issued_token_was_minted_for() {
    fn text(out: &mut Vec<u8>, value: &str) {
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    let record = Memory::sealed([1_700_000_000_250]).0.lock().unwrap().1[0].clone();
    let plain = busbar_contract::json::to_string(&project(&record, &no_plane).0).unwrap();
    let plain = json::parse_value(plain.as_bytes()).unwrap();
    assert!(
        plain.get("minted_via").is_some_and(|via| via.is_null()),
        "a record sealed without the tail serves minted_via null: {plain}"
    );

    let mut body = busbar_kernel_audit::journal_body(&record).unwrap();
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    text(&mut body, "minted_via");
    text(&mut body, "issuer");
    text(&mut body, "client-7f3a");
    let minted = busbar_kernel_audit::from_journal_body(&body, &|_: &str| None)
        .expect("a body carrying the minted-via tail decodes")
        .expect("it is an audit record");
    let served = busbar_contract::json::to_string(&project(&minted, &no_plane).0).unwrap();
    let served = json::parse_value(served.as_bytes()).unwrap();
    assert_eq!(
        served["minted_via"]["issuer"].as_str(),
        Some("issuer"),
        "{served}"
    );
    assert_eq!(
        served["minted_via"]["client"].as_str(),
        Some("client-7f3a"),
        "{served}"
    );
}

/// RED (A2 v2 section 9): `/records` names the delegated token a unit was admitted on, from the
/// record's own sealed bytes: `delegate` is `{id, chain, exp, audience, ceiling, scope_digest}`
/// when the record seals the delegate tail, and null on every record that does not. The body
/// carries the tail as docs/audit-chain-digest-v7.md frames it: an empty records tail, the text
/// `delegate`, the token id, the ancestor count and ids, `exp`, the audience and the ceiling
/// (each behind its present flag) and the 32-byte scope digest.
#[test]
fn records_name_the_delegated_token_a_unit_was_admitted_on() {
    fn text(out: &mut Vec<u8>, value: &str) {
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    let record = Memory::sealed([1_700_000_000_250]).0.lock().unwrap().1[0].clone();
    let plain = busbar_contract::json::to_string(&project(&record, &no_plane).0).unwrap();
    let plain = json::parse_value(plain.as_bytes()).unwrap();
    assert!(
        plain
            .get("delegate")
            .is_some_and(|delegate| delegate.is_null()),
        "a record sealed without the tail serves delegate null: {plain}"
    );

    let mut body = busbar_kernel_audit::journal_body(&record).unwrap();
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    text(&mut body, "delegate");
    text(&mut body, "dt_child");
    body.extend_from_slice(&1u64.to_be_bytes());
    text(&mut body, "dt_parent");
    body.extend_from_slice(&1_700_000_900u64.to_be_bytes());
    body.extend_from_slice(&1u64.to_be_bytes());
    text(&mut body, "urn:test:plane-a");
    body.extend_from_slice(&1u64.to_be_bytes());
    body.extend_from_slice(&5_000_000u64.to_be_bytes());
    body.extend_from_slice(&32u32.to_be_bytes());
    body.extend_from_slice(&[0x5c; 32]);
    let delegated = busbar_kernel_audit::from_journal_body(&body, &|_: &str| None)
        .expect("a body carrying the delegate tail decodes")
        .expect("it is an audit record");
    let served = busbar_contract::json::to_string(&project(&delegated, &no_plane).0).unwrap();
    let served = json::parse_value(served.as_bytes()).unwrap();
    let delegate = &served["delegate"];
    assert_eq!(delegate["id"].as_str(), Some("dt_child"), "{served}");
    assert_eq!(delegate["chain"][0].as_str(), Some("dt_parent"), "{served}");
    assert_eq!(delegate["exp"].as_u64(), Some(1_700_000_900), "{served}");
    assert_eq!(delegate["audience"].as_str(), Some("urn:test:plane-a"));
    assert_eq!(delegate["ceiling"].as_u64(), Some(5_000_000), "{served}");
    assert_eq!(
        delegate["scope_digest"].as_str(),
        Some("5c".repeat(32).as_str()),
        "{served}"
    );
    assert_eq!(
        served["key"], plain["key"],
        "the subject stays the root key the token was minted under"
    );
}

// ------------------------------------------------------------------------------------------------
// GET /records/stream (owner rule 41): the same records, live, resumed from `Last-Event-ID`.
// ------------------------------------------------------------------------------------------------

mod live_stream {
    use super::*;
    use std::time::Duration;

    use axum::http::HeaderMap;
    use busbar_kernel::governance::drain::ShutdownIntent;

    use crate::root::units_admin::live::records_stream;

    const STALL: Duration = Duration::from_secs(30);

    fn planes() -> crate::root::units_admin::PlaneLookup {
        Arc::new(no_plane)
    }

    fn resuming(id: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "last-event-id",
            id.parse().expect("an event id is a header value"),
        );
        headers
    }

    /// One event of a stream: its `id` (none on the closing event), its name and its data.
    #[derive(Debug)]
    struct Event {
        id: Option<String>,
        name: String,
        data: Value,
    }

    /// The whole body of a stream that has ended, as its events (comment lines dropped).
    async fn events(response: axum::response::Response) -> Vec<Event> {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the stream's body");
        let text = String::from_utf8(bytes.to_vec()).expect("an event stream is text");
        text.split("\n\n")
            .filter_map(|block| {
                let (mut id, mut name, mut data) = (None, None, None);
                for line in block.lines() {
                    if let Some(value) = line.strip_prefix("id: ") {
                        id = Some(value.to_string());
                    } else if let Some(value) = line.strip_prefix("event: ") {
                        name = Some(value.to_string());
                    } else if let Some(value) = line.strip_prefix("data: ") {
                        data = Some(json::parse_value(value.as_bytes()).expect("data is JSON"));
                    }
                }
                Some(Event {
                    id,
                    name: name?,
                    data: data?,
                })
            })
            .collect()
    }

    fn record_seqs(events: &[Event]) -> Vec<u64> {
        events
            .iter()
            .filter(|event| event.name == "record")
            .map(|event| event.data["seq"].as_str().unwrap().parse().unwrap())
            .collect()
    }

    fn closed_by(events: &[Event]) -> &str {
        let last = events
            .last()
            .expect("a stream that ended has a closing event");
        assert_eq!(
            last.name, "close",
            "the last event closes the stream: {events:?}"
        );
        last.data["reason"]
            .as_str()
            .expect("a closing event names its reason")
    }

    /// A reader that reads nothing holds at most one page: the producer queues that page, waits
    /// the stall, then queues `close` with `slow_reader` and ends. The reader that comes back with
    /// the last id it took gets the next record, and nothing it already had.
    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_holds_one_page_is_closed_as_slow_and_resumes_after_its_last_event() {
        let memory = Arc::new(Memory::sealed((1..=12).map(|n| n * 1_000)));
        let view: Arc<dyn AuditView> = memory.clone();

        let response = records_stream(
            Arc::clone(&view),
            planes(),
            Some("limit=4"),
            &HeaderMap::new(),
            STALL,
            None,
        )
        .await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()["content-type"],
            "text/event-stream",
            "the stream is an event stream"
        );
        // Nobody reads for twice the stall.
        tokio::time::sleep(STALL * 2).await;
        let first = events(response).await;
        assert_eq!(
            record_seqs(&first),
            vec![1, 2, 3, 4],
            "one page and no more waited for the reader: {first:?}"
        );
        assert_eq!(closed_by(&first), "slow_reader");
        assert_eq!(
            first.len(),
            5,
            "the page, then the closing event: {first:?}"
        );
        assert_eq!(
            first[3].id.as_deref(),
            Some(format!("rc1.{NODE:016x}.5").as_str()),
            "an event's id is the position after its record"
        );

        let last = first[3].id.clone().unwrap();
        let response = records_stream(
            view,
            planes(),
            Some("limit=4"),
            &resuming(&last),
            STALL,
            None,
        )
        .await;
        tokio::time::sleep(STALL * 2).await;
        let again = events(response).await;
        assert_eq!(
            record_seqs(&again),
            vec![5, 6, 7, 8],
            "the reconnect resumes after the last event read: {again:?}"
        );
        assert_eq!(closed_by(&again), "slow_reader");
    }

    #[tokio::test(start_paused = true)]
    async fn a_cut_after_open_closes_the_stream_before_emitting_later_rows() {
        let memory = Arc::new(Memory::sealed((1..=4).map(|n| n * 1_000)));
        let response = records_stream(
            memory.clone(),
            planes(),
            Some("limit=1"),
            &HeaderMap::new(),
            STALL,
            None,
        )
        .await;
        memory.0.lock().unwrap().1.retain(|record| record.seq >= 4);
        let received = tokio::time::timeout(STALL, events(response)).await.unwrap();
        assert_eq!(record_seqs(&received), vec![1]);
        assert_eq!(closed_by(&received), "cursor_expired");
    }

    /// A reader that keeps reading is served every record, the ones sealed while it waits
    /// included, in chain order, until the node drains; the drain closes it as `draining`.
    #[tokio::test(start_paused = true)]
    async fn a_reader_is_served_every_record_as_it_is_sealed_until_the_node_drains() {
        let memory = Arc::new(Memory::sealed((1..=3).map(|n| n * 1_000)));
        let view: Arc<dyn AuditView> = memory.clone();
        let (drain, draining) = tokio::sync::watch::channel(ShutdownIntent::Serving);

        let response = records_stream(
            view,
            planes(),
            None,
            &HeaderMap::new(),
            STALL,
            Some(draining),
        )
        .await;
        let reader = tokio::spawn(events(response));
        tokio::time::sleep(Duration::from_secs(1)).await;
        memory.seal(4_000);
        memory.seal(5_000);
        crate::root::durability::records_pulse().notify_waiters();
        tokio::time::sleep(Duration::from_secs(1)).await;
        drain
            .send(ShutdownIntent::Operator)
            .expect("the stream holds the drain input");
        let served = reader.await.expect("the reader");
        assert_eq!(record_seqs(&served), vec![1, 2, 3, 4, 5], "{served:?}");
        assert_eq!(closed_by(&served), "draining");
    }

    /// The stream refuses what `GET /records` refuses: another node's position, a malformed one,
    /// and `wait`, which a stream does not take.
    #[tokio::test]
    async fn the_stream_refuses_a_foreign_or_malformed_position_and_wait() {
        let view: Arc<dyn AuditView> = Arc::new(Memory::sealed([1_000]));
        for (query, headers, reason) in [
            (
                None,
                resuming("rc1.00000000000000aa.1"),
                Some("cursor_mismatch"),
            ),
            (None, resuming("nonsense"), Some("malformed_cursor")),
            (Some("wait=5"), HeaderMap::new(), None),
            (Some("pool=x"), HeaderMap::new(), None),
        ] {
            let response =
                records_stream(Arc::clone(&view), planes(), query, &headers, STALL, None).await;
            assert_eq!(response.status(), 400, "{query:?} {headers:?}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = json::parse_value(&body).expect("the refusal is the admin envelope");
            assert_eq!(body["error"]["code"], "invalid_request");
            if let Some(reason) = reason {
                assert_eq!(body["error"]["reason"], reason, "{body}");
            }
        }
    }
}

#[tokio::test]
async fn seek_refuses_an_unavailable_midpoint() {
    struct Missing;
    #[async_trait::async_trait]
    impl AuditView for Missing {
        fn read(&self, _: &mut dyn FnMut(&AuditChain, Option<&[AuditRecord]>)) {}
        async fn read_window(
            &self,
            _: u64,
            _: u64,
            _: &mut (dyn for<'chain, 'records> FnMut(
                &'chain AuditChain,
                Option<&'records [AuditRecord]>,
            ) + Send),
        ) {
        }
        fn keys(&self) -> AuditKeySet {
            AuditKeySet::new()
        }
    }
    assert_eq!(
        crate::root::units_admin::records::seek(&Missing, 100, 5).await,
        Err(())
    );
}

#[tokio::test]
async fn records_from_ms_does_not_skip_units_before_a_non_unit_position() {
    let view = Memory::sealed([1_000, 2_000, 3_000, 4_000, 5_000]);
    // Model the AuditView contract: a certificate occupies position 3 but is not
    // a unit row. The chain head remains 6, making 3 the first seek midpoint.
    view.0.lock().unwrap().1.retain(|record| record.seq != 3);
    let (status, body) = page(&view, "?from_ms=2000").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(seqs(&body), vec![2, 4, 5]);
    let (status, body) = page(&view, "?from_ms=6000").await;
    assert_eq!(status, 200, "{body}");
    assert!(seqs(&body).is_empty());
    assert_eq!(body["complete"], true);
}

/// `/records` with no `limit` serves 200 records a page: the 201st is on the next page, and an
/// explicit `limit=201` is served whole (the default is not a cap).
#[tokio::test]
async fn records_limit_default_admits_200_and_pages_at_201() {
    use busbar_core_admin::v1::records::RECORDS_LIMIT_DEFAULT;
    assert_eq!(RECORDS_LIMIT_DEFAULT, 200);
    let query = crate::root::units_admin::records::parse_query("/api/v1/admin/records").unwrap();
    assert_eq!(query.limit, 200);
    let view = Memory::sealed((1..=201).map(|n| n * 1_000));
    let (status, body) = page(&view, "").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(seqs(&body), (1..=200).collect::<Vec<_>>());
    assert_eq!(body["complete"], false, "the 201st record is a next page");
    let (status, body) = page(&view, "?limit=201").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(seqs(&body).len(), 201);
    assert_eq!(body["complete"], true);
}

/// `limit` is at most 1000: 1000 is served as a page of 1000, 1001 is refused.
#[tokio::test]
async fn records_limit_max_admits_1000_and_refuses_1001() {
    use busbar_core_admin::v1::records::RECORDS_LIMIT_MAX;
    assert_eq!(RECORDS_LIMIT_MAX, 1_000);
    let view = Memory::sealed((1..=1_001).map(|n| n * 1_000));
    let (status, body) = page(&view, "?limit=1000").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(seqs(&body).len(), 1_000);
    assert_eq!(body["complete"], false, "the 1001st record is a next page");
    let (status, body) = page(&view, "?limit=1001").await;
    assert_eq!(status, 400, "{body}");
}

/// `wait` is at most 30 seconds: 30 is read, 31 is refused.
#[test]
fn records_wait_max_secs_admits_30_and_refuses_31() {
    use crate::root::units_admin::records::parse_query;
    use busbar_core_admin::v1::records::RECORDS_WAIT_MAX_SECS;
    assert_eq!(RECORDS_WAIT_MAX_SECS, 30);
    assert_eq!(parse_query("/records?wait=29").unwrap().wait, 29);
    assert_eq!(parse_query("/records?wait=30").unwrap().wait, 30);
    assert!(parse_query("/records?wait=31").is_err());
    assert_eq!(
        crate::root::units_admin::live::WAIT,
        std::time::Duration::from_secs(30),
        "a held read waits the published 30 seconds"
    );
}

/// One request scans at most 10_000 sealed records: when none of 10_000 match, the page ends
/// complete at the head; with a 10_001st record the scan stops at 10_000 and continues from 10_001.
#[tokio::test]
async fn records_scan_bound_admits_10000_and_refuses_10001() {
    assert_eq!(busbar_core_admin::v1::records::RECORDS_SCAN_BOUND, 10_000);
    let unmatched = "?key=pseudonym-0";
    let exact = Memory::sealed((1..=10_000).map(|n| n * 1_000));
    let (status, body) = page(&exact, unmatched).await;
    assert_eq!(status, 200, "{body}");
    assert!(seqs(&body).is_empty());
    assert_eq!(body["complete"], true, "10_000 records are all scanned");
    assert_eq!(
        body["next_cursor"].as_str().unwrap(),
        format!("rc1.{NODE:016x}.10001")
    );
    let over = Memory::sealed((1..=10_001).map(|n| n * 1_000));
    let (status, body) = page(&over, unmatched).await;
    assert_eq!(status, 200, "{body}");
    assert!(seqs(&body).is_empty());
    assert_eq!(
        body["complete"], false,
        "the 10_001st record is not scanned"
    );
    assert_eq!(
        body["next_cursor"].as_str().unwrap(),
        format!("rc1.{NODE:016x}.10001"),
        "the next request continues at the 10_001st"
    );
}
