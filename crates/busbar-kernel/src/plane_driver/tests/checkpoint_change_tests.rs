// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SP-M2: an unchanged piece still asks the shared budget whether the stream must be cut.

use busbar_contract::caps::OriginKind;
use busbar_contract::measurement::UNITS_REPORTED;
use busbar_contract::records::VirtualKey;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};

use crate::registry::Generation;

const NOW: u64 = 1_700_000_000;

fn ctx(key: u64) -> UnitCtx {
    UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(key),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

fn card_cost(budget_cents: Option<u64>) -> Arc<CostBasis> {
    let limits = budget_cents
        .map(|amount| {
            vec![LimitCfg {
                of: None,
                metric: LimitMetric::Budget,
                amount,
                per: Some(LimitWindow::Month),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }]
        })
        .unwrap_or_default();
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits,
            ..Default::default()
        },
    )]);
    let card = BTreeMap::from([(
        "m".to_string(),
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
        ]),
    )]);
    Arc::new(CostBasis::resolve_parts(Some(&card), 0, &groups))
}

fn unit(cost: &Arc<CostBasis>) -> UnitMoney {
    UnitMoney {
        key: Arc::new(VirtualKey {
            id: "k".into(),
            generation_hash: "h:k".into(),
            name: "k".into(),
            enabled: true,
            group: Some("g".into()),
            revision: 1,
            ..Default::default()
        }),
        cost: Arc::clone(cost),
        member_set: Default::default(),
        lane: "m".into(),
        classes: Arc::from(vec!["input".to_string(), "output".to_string()]),
        arrived: NOW,
        fee: FeeRefund::CallerStatus,
        charge: Default::default(),
    }
}

fn reported(amount: u64) -> [UnitCount; 1] {
    [UnitCount {
        class: 0,
        source: UNITS_REPORTED,
        amount,
    }]
}

struct Quiet;
impl EndPost for Quiet {
    fn checkpoint_facts(&self, _key: busbar_contract::caps::UnitKey, out: &mut Vec<u8>) -> bool {
        // Root audit facts are opaque to the kernel; supply a capture for signed custody.
        out.extend_from_slice(b"{}");
        true
    }
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

async fn governor() -> Arc<GovState> {
    Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("the real store opens governance"),
    )
}

/// A one-cent budget shared by two units: the second unit's settlement drains it, and the first
/// unit's next unchanged piece is still cut mid-session. (The staged-on-change half of this test,
/// `checkpoint_staged_on_change_only`, went with the running unit checkpoint custody: DEL6 D2.)
#[tokio::test]
async fn an_unchanged_piece_is_still_cut_once_another_unit_drains_the_shared_budget() {
    let cost = card_cost(Some(1));
    let money = PlaneMoney::new(governor().await, Arc::new(Quiet));
    money.open(UnitKey::new(1), unit(&cost));
    money.open(UnitKey::new(2), unit(&cost));
    assert_eq!(money.session_opened(&ctx(1)), Ok(()));
    for frame in 0..10u32 {
        assert_eq!(
            money.checkpoint(&ctx(1), &reported(100)),
            Checkpoint::Continue,
            "frame {frame} is within the budget"
        );
    }
    assert_eq!(
        money.checkpoint(&ctx(2), &reported(9_950)),
        Checkpoint::Continue
    );
    money.settle_end(UnitKey::new(2), 200);
    assert_eq!(
        money.checkpoint(&ctx(1), &reported(100)),
        Checkpoint::Cut,
        "an unchanged piece still cuts once another unit drained the shared budget"
    );
}

/// A root whose captured facts are `len` bytes: written whole (`written`), or a write that failed
/// after them (`false` with the bytes it wrote before the failure left in `out`).
struct Facts {
    len: usize,
    written: bool,
}
impl EndPost for Facts {
    fn checkpoint_facts(&self, _key: busbar_contract::caps::UnitKey, out: &mut Vec<u8>) -> bool {
        out.resize(self.len, b'x');
        self.written
    }
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

/// Every WARN line's `diag` field, in order.
#[derive(Clone, Default)]
struct DiagWarns(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for DiagWarns {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        struct Diag(Option<String>);
        impl tracing::field::Visit for Diag {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "diag" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut diag = Diag(None);
        event.record(&mut diag);
        if let Some(diag) = diag.0 {
            self.0.lock().unwrap().push(diag);
        }
    }
}

/// Opens unit `key` over `post`, takes one checkpoint of it, and answers the checkpoint's verdict,
/// the audit facts the unit then keeps, and the WARN codes logged meanwhile.
async fn captured(post: Facts, key: u64) -> (Checkpoint, Option<AuditFacts>, Vec<String>) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let warns = DiagWarns::default();
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(warns.clone()));
    let cost = card_cost(None);
    let money = PlaneMoney::new(governor().await, Arc::new(post));
    money.open(UnitKey::new(key), unit(&cost));
    let verdict = money.checkpoint(&ctx(key), &reported(100));
    let facts = money
        .shard(UnitKey::new(key))
        .get(&UnitKey::new(key))
        .expect("the unit is open")
        .checkpoint_audit
        .clone();
    let logged = warns.0.lock().unwrap().clone();
    (verdict, facts, logged)
}

/// The bounded record kept in place of `len` captured bytes: its kind, the full size and the
/// SHA-256 of all the bytes.
fn bounded(kind: &str, len: usize) -> Vec<u8> {
    let sha = hex::encode(crate::hashing::Sha256::digest(vec![b'x'; len]));
    format!("{{\"{kind}\":true,\"bytes\":{len},\"sha256\":\"{sha}\"}}").into_bytes()
}

/// LIM-MAX_AUDIT_BYTES: captured facts of exactly `MAX_AUDIT_BYTES` are kept whole, and nothing is
/// logged.
#[tokio::test]
async fn captured_facts_at_the_audit_bound_are_kept_whole() {
    let max = crate::governance::selected::partitions::MAX_AUDIT_BYTES;
    let (verdict, facts, logged) = captured(
        Facts {
            len: max,
            written: true,
        },
        0x2061_0001,
    )
    .await;
    assert_eq!(verdict, Checkpoint::Continue);
    assert_eq!(facts.as_deref(), Some(&vec![b'x'; max][..]));
    assert!(logged.is_empty(), "nothing is logged: {logged:?}");
}

/// LIM-MAX_AUDIT_BYTES: captured facts one byte over `MAX_AUDIT_BYTES` are kept as the bounded
/// `oversize` record (their full size and SHA-256), the request is not cut, and BUSBAR-2061 is
/// logged once for the unit (its open and its checkpoint both captured them).
#[tokio::test]
async fn captured_facts_over_the_audit_bound_keep_a_bounded_oversize_record() {
    let over = crate::governance::selected::partitions::MAX_AUDIT_BYTES + 1;
    let (verdict, facts, logged) = captured(
        Facts {
            len: over,
            written: true,
        },
        0x2061_0002,
    )
    .await;
    assert_eq!(verdict, Checkpoint::Continue, "the request is never cut");
    assert_eq!(facts.as_deref(), Some(&bounded("oversize", over)[..]));
    assert_eq!(
        logged,
        vec!["BUSBAR-2061".to_owned()],
        "logged once per unit"
    );
}

/// LIM-MAX_AUDIT_BYTES: facts the root failed to serialize are never dropped silently: the unit
/// keeps the bounded `unserializable` record (the size and SHA-256 of what the root wrote before
/// the failure), the request is not cut, and BUSBAR-2061 is logged once for the unit.
#[tokio::test]
async fn unserializable_facts_keep_a_bounded_unserializable_record() {
    let (verdict, facts, logged) = captured(
        Facts {
            len: 7,
            written: false,
        },
        0x2061_0003,
    )
    .await;
    assert_eq!(verdict, Checkpoint::Continue, "the request is never cut");
    assert_eq!(facts.as_deref(), Some(&bounded("unserializable", 7)[..]));
    assert_eq!(
        logged,
        vec!["BUSBAR-2061".to_owned()],
        "logged once per unit"
    );
}
