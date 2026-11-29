// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE_NODE SEALED RECORD FIXTURE (OWED P095-22: sealed record contents and provenance).
//!
//! A native unit's record-to-be is opened on the node's end post as `install_native` opens it
//! ([`Node::open_native`]: principal, the one arrival reading, the rate-card history pinned at the
//! open), fed by the taps the native drive calls while the unit runs (the egress journal's
//! `dispatched`, the hook stage's `hooks_ran`, the drive's measurement), frozen by the node's own
//! native record builder ([`Node::native_inputs`], what `freeze_native_inputs` builds from the
//! terminal) and staged and confirmed on a real book exactly as `advance_native` does. What each
//! test reads is the record the book sealed.

use super::*;
use busbar_contract::caps::{AuditFacts, ReasonCode, StepName};
use busbar_kernel_audit::{AuditRecord, HookHead};
use busbar_kernel_ledger::cost::Author;

/// The one arrival reading every unit here is opened at (milliseconds since the epoch).
const ARRIVED_MS: u64 = 1_700_000_000_250;
/// The arrival's reading on the drive's monotonic clock (nanoseconds).
const ARRIVED_NS: u64 = 1_000_000_000;
/// The lane of the verified destination a unit is routed to.
const DESTINATION: &str = "plane-a\u{1f}seal-dest";

struct Rig {
    node: Arc<Node>,
    post: Arc<NodeEndPost>,
    book: Arc<Mutex<crate::root::durability::Durability>>,
    _store: crate::root::durability::tests::NativeFixture,
}

impl Rig {
    /// A node bound to a real book whose native units pin `cards` at their open.
    async fn new(cards: Option<crate::root::kernel::PinnedHistory>) -> Self {
        let store = crate::root::durability::tests::NativeFixture::new(7).await;
        let book = Arc::new(Mutex::new(store.book().await));
        let node = Arc::new(Node::with_rate_cards(Arc::new(move || cards.clone())));
        node.bind_book(Arc::clone(&book));
        let post = Arc::new(NodeEndPost::new(Arc::clone(&node)));
        Self {
            node,
            post,
            book,
            _store: store,
        }
    }

    /// Open native unit `unit` as `install_native` does, arriving at `arrived_ms`.
    fn open_at(&self, unit: u64, arrived_ms: u64) -> UnitKey {
        let key = UnitKey::new(unit);
        self.node.open_native(
            &self.post,
            key,
            PrincipalId::new("acct:record"),
            Arrived::at(arrived_ms, unit),
            OriginKind::Client,
        );
        key
    }

    fn open(&self, unit: u64) -> UnitKey {
        self.open_at(unit, ARRIVED_MS)
    }

    /// What the native drive hands the node of its unit's answer: the status the caller was
    /// answered with, its first body write and its last frame, as readings after `ARRIVED_NS`,
    /// and the dials its walk reported making.
    fn answered(
        &self,
        key: UnitKey,
        status: u16,
        first_write_after_ns: Option<u64>,
        ended_after_ns: u64,
        attempts: u32,
    ) {
        self.post.answered(
            key,
            Measured::of(
                status,
                ARRIVED_NS,
                first_write_after_ns.map(|after| ARRIVED_NS + after),
                ARRIVED_NS + ended_after_ns,
            ),
            attempts,
        );
    }

    /// End `key` with `outcome` as an unadmitted native terminal, freeze its line with the node's
    /// native record builder, stage and confirm it on the book; the record it sealed.
    async fn seal(&self, key: UnitKey, outcome: Outcome) -> AuditRecord {
        self.seal_admitted(key, outcome, None).await
    }

    /// [`Rig::seal`] for a native terminal `admitted` to a walk (its plane-qualified member set, as
    /// the admission resolved it) with its original money report, or unadmitted (`None`).
    async fn seal_admitted(
        &self,
        key: UnitKey,
        outcome: Outcome,
        admitted: Option<(&str, &Report)>,
    ) -> AuditRecord {
        let before = self.records().len();
        let ctx = ctx(key);
        let facts = AuditFacts {
            op_class: OpClassId::new("data"),
            finish: if outcome.is_completed() {
                busbar_contract::unit::FinishClass::Complete
            } else {
                busbar_contract::unit::FinishClass::Error
            },
        };
        let pass = crate::root::durability::tests::audit_pass();
        let frozen = {
            let units = self.post.lock(key);
            let open = units
                .get(&key)
                .expect("the unit is open on the node's post");
            match crate::root::durability::FrozenNativeAudit::prepare((), &self.book, &pass, |_| {
                self.node.native_inputs(
                    &ctx,
                    outcome,
                    facts,
                    admitted.map(|(walk, _)| walk.into()).as_ref(),
                    open,
                    admitted.map(|(_, report)| report),
                )
            }) {
                Ok((frozen, ())) => frozen,
                Err(refused) => panic!("the native line froze: {:?}", refused.why),
            }
        };
        let mut staged = None;
        crate::root::durability::Durability::stage_native(
            &self.book,
            &frozen,
            &pass,
            &self.node.durability_token,
            &mut staged,
        )
        .expect("the native line stages");
        staged
            .expect("the stage installed its run")
            .confirm_journal()
            .await
            .expect("the journal confirms the native line");
        self.post.close(key);
        let records = self.records();
        assert_eq!(
            records.len(),
            before + 1,
            "one record for the one unit: {records:?}"
        );
        records.last().cloned().expect("the unit's record")
    }

    fn records(&self) -> Vec<AuditRecord> {
        self.book
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .audit_records()
            .to_vec()
    }
}

fn ctx(key: UnitKey) -> UnitCtx {
    UnitCtx {
        call: CallId::UNBOUND,
        key,
        origin: OriginKind::Client,
        session: None,
        generation: busbar_kernel::registry::Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

/// OWED F:180 (cut-root 449): a native unit's record names the verified destination it was routed
/// to: the one verified lane its Route leg was lent (`NodeEndPost::routed`), and the verified lane
/// its egress walk dialled (the egress journal's `dispatched`, the native drive's tap).
#[tokio::test]
async fn a_borrowed_unit_seals_its_verified_destination() {
    use busbar_kernel_egress::ports::{Dispatched, Journal};
    let rig = Rig::new(None).await;
    let lane = LaneId::new(DESTINATION);

    let routed = rig.open(1);
    busbar_kernel::teller::UnitTaps::routed(
        &*rig.post,
        &ctx(routed),
        &[VerifiedDestination::seal(
            &busbar_kernel::test_hooks::tokens::grant::<busbar_contract::caps::Dial>(),
            lane,
        )],
    );
    let record = rig.seal(routed, Outcome::Completed).await;
    assert_eq!(
        record.what.destination.as_deref(),
        Some(DESTINATION),
        "the record names the one verified destination the unit was routed to"
    );

    let dialled = rig.open(2);
    assert_eq!(
        rig.post.dispatched(&Dispatched {
            leg: 0,
            attempt: 1,
            member_set: Text::EMPTY,
            destination: busbar_contract::dest::DestinationId::new(0),
            lane: Some(Text::fixed(DESTINATION)),
            unit: dialled,
        }),
        Ok(()),
        "the open unit takes its dispatch facts"
    );
    let record = rig.seal(dialled, Outcome::Completed).await;
    assert_eq!(
        record.what.destination.as_deref(),
        Some(DESTINATION),
        "the record names the verified destination the egress walk dialled"
    );
    assert_eq!(record.unit.attempts_total, 1, "one dial, one attempt");
    assert_eq!(record.controls.hold_ref, None, "no hold is journalled");
    assert_eq!(
        record.controls.settle_ref, None,
        "no settlement is journalled"
    );
}

/// OWED F:183 (cut-root 452): a native request refused at its open (its route's chain denied it
/// before any unit opened: `PhysicalRefusal::counted`) is counted on its core, and the node's
/// flush seals ONE Refused record for it, with its step and reason, and no amount.
#[tokio::test]
async fn a_session_refused_at_its_open_seals_a_refused_record() {
    let rig = Rig::new(None).await;
    rig.node
        .core_audit()
        .count_refusal("listen", StepName::Approve, ReasonCode::ScopeDenied, 403);
    rig.node
        .flush_cores()
        .await
        .expect("the flush commits the refusal line");
    let records = rig.records();
    assert_eq!(
        records.len(),
        1,
        "a refused open gets one record: {records:?}"
    );
    let record = &records[0];
    assert_eq!(
        record.outcome.unit_end,
        Outcome::Refused(StepName::Approve, ReasonCode::ScopeDenied),
        "the record says the open was refused, at which step and why"
    );
    assert_eq!(record.outcome.step, Some(StepName::Approve));
    assert_eq!(record.unit.status, 403, "the status the refusal answered");
    assert_eq!(record.unit.attempts_total, 1, "one refused request");
    assert!(
        record.usage.lines.is_empty(),
        "a refused open has no amount: {:?}",
        record.usage.lines
    );
    assert_eq!(record.usage.fee_count, 0, "and no fee");
}

fn hook(name: &'static str, head: HookHead, failed: bool) -> HookApplied {
    HookApplied {
        hook: Text::fixed(name),
        head,
        failed,
    }
}

/// A native unit the hook stage reported `stages` for (one `hooks_ran` per stage, in order),
/// sealed completed.
async fn sealed_after(stages: &[&[HookApplied]]) -> AuditRecord {
    let rig = Rig::new(None).await;
    let key = rig.open(1);
    for &hooks in stages {
        busbar_kernel::plane_driver::HookJournal::hooks_ran(
            &*rig.post,
            &busbar_kernel::plane_driver::HooksRan { unit: key, hooks },
        );
    }
    rig.seal(key, Outcome::Completed).await
}

/// OWED F:184 (cut-root 453): the record lists every hook that ran, in order, with its head.
#[tokio::test]
async fn a_unit_that_passed_two_hooks_seals_both_in_order_with_their_heads() {
    let record = sealed_after(&[
        &[hook("screen", HookHead::Pass, false)],
        &[hook("compress", HookHead::Modify, false)],
    ])
    .await;
    assert_eq!(
        record.controls.hooks_applied,
        vec![
            hook("screen", HookHead::Pass, false),
            hook("compress", HookHead::Modify, false),
        ],
        "the record lists every hook that ran, in order, with its head"
    );
    assert!(!record.outcome.hook_failed, "no hook failed");
}

/// OWED F:185 (cut-root 454): the failed hook is listed, marked failed, and the record says so.
#[tokio::test]
async fn a_unit_whose_hook_failed_seals_it_as_failed() {
    let record = sealed_after(&[&[
        hook("screen", HookHead::Pass, true),
        hook("compress", HookHead::Modify, false),
    ]])
    .await;
    assert_eq!(
        record.controls.hooks_applied,
        vec![
            hook("screen", HookHead::Pass, true),
            hook("compress", HookHead::Modify, false),
        ],
        "the failed hook is in the record, marked failed"
    );
    assert!(record.outcome.hook_failed, "the record says a hook failed");
}

/// OWED F:186 (cut-root 455): no hook ran, none is listed, and none failed.
#[tokio::test]
async fn a_unit_with_no_hooks_seals_an_empty_hook_list() {
    let record = sealed_after(&[]).await;
    assert!(
        record.controls.hooks_applied.is_empty(),
        "no hook ran, none is listed: {:?}",
        record.controls.hooks_applied
    );
    assert!(!record.outcome.hook_failed, "no hook failed");
}

/// A history of `entries` (effective from, author), each over an empty card, pinned at its head.
fn pinned(entries: Vec<(u64, Author)>) -> crate::root::kernel::PinnedHistory {
    let mut history = busbar_kernel_ledger::cost::History::new();
    let mut head = busbar_kernel_ledger::cost::HistorySeq::OPENING;
    for (effective_from, author) in entries {
        head = history.append(busbar_kernel_ledger::cost::PriceEntryDraft {
            effective_from,
            effective_until: None,
            rate_card: crate::root::kernel::rate_card_from_config(
                std::iter::empty::<(&str, busbar_contract::billing::ClassRates)>(),
                0,
                false,
            ),
            appended_at: effective_from,
            author,
        });
    }
    crate::root::kernel::PinnedHistory::for_test(Arc::new(history), head)
}

/// The identity of entry `n` of `history`, as a record names it.
fn entry_key(history: &crate::root::kernel::PinnedHistory, n: usize) -> [u8; 20] {
    history.view().entries()[n].key().0
}

/// OWED F:187 (cut-root 456), MONEY provenance: a native unit's record names the policy generation
/// (and the card entry) of the configuration in force at its ARRIVAL, not the history's head.
#[tokio::test]
async fn a_unit_seals_the_policy_epoch_of_the_configuration_in_force_when_it_arrived() {
    const NEXT_MS: u64 = ARRIVED_MS + 60_000;
    let history = pinned(vec![
        (0, Author::Config { policy_epoch: 3 }),
        (NEXT_MS, Author::Config { policy_epoch: 5 }),
    ]);
    let rig = Rig::new(Some(history.clone())).await;

    let key = rig.open(1);
    let record = rig.seal(key, Outcome::Completed).await;
    assert_eq!(
        record.controls.policy_epoch, 3,
        "the record names the generation of the configuration in force at the unit's arrival, \
         not the head's"
    );
    assert_eq!(
        record.usage.rate_card_version,
        Some(entry_key(&history, 0)),
        "and its card is the entry in force at that same instant"
    );

    let key = rig.open_at(2, NEXT_MS);
    let record = rig.seal(key, Outcome::Completed).await;
    assert_eq!(
        record.controls.policy_epoch, 5,
        "a unit arriving after the next configuration names that one"
    );
    assert_eq!(record.usage.rate_card_version, Some(entry_key(&history, 1)));
}

/// OWED G:2 (cut-root 457), MONEY provenance: under a history whose entry in force is an Amend over
/// a `Config { policy_epoch: 4 }` entry, the record seals policy epoch 4 (an amendment corrects a
/// price; the generation is the configuration's) and the amendment's entry as its card.
#[tokio::test]
async fn a_unit_under_an_amended_card_seals_the_configuration_beneath_it() {
    let history = pinned(vec![
        (0, Author::Config { policy_epoch: 4 }),
        (
            0,
            Author::Amend {
                reason_hash: [7; 32],
            },
        ),
    ]);
    let rig = Rig::new(Some(history.clone())).await;
    let key = rig.open(1);
    let record = rig.seal(key, Outcome::Completed).await;
    assert_eq!(
        record.controls.policy_epoch, 4,
        "an amendment corrects a price; the generation is the configuration beneath it"
    );
    assert_eq!(
        record.usage.rate_card_version,
        Some(entry_key(&history, 1)),
        "the card version is the amendment that priced the arrival"
    );
}

/// OWED G:3 (cut-root 458), MONEY provenance: with no pinned history a sealed unit carries policy
/// epoch 0 and no card entry.
#[tokio::test]
async fn a_unit_admitted_under_no_history_seals_no_policy_generation() {
    let rig = Rig::new(None).await;
    let key = rig.open(1);
    let record = rig.seal(key, Outcome::Completed).await;
    assert_eq!(record.controls.policy_epoch, 0, "no history, no generation");
    assert_eq!(
        record.usage.rate_card_version, None,
        "no history has no rate-card identity"
    );
}

/// OWED G:5 (cut-root 460), RED (ADMIN-API-1.6 §9): a unit answered 200 whose first body write was
/// 5 ms after its arrival seals status 200, ttft_us 5000 and a total.
#[tokio::test]
async fn timing_sealed_before_post() {
    let rig = Rig::new(None).await;
    let key = rig.open(1);
    rig.answered(key, 200, Some(5_000_000), 9_000_000, 0);
    let record = rig.seal(key, Outcome::Completed).await;
    assert_eq!(
        record.unit.status, 200,
        "the status the caller was answered with"
    );
    assert_eq!(
        record.unit.ttft_us, 5_000,
        "the first write, in microseconds"
    );
    assert_eq!(
        record.unit.total_us, 9_000,
        "the last frame, in microseconds"
    );
}

/// OWED G:6 (cut-root 461), RED: a unit that wrote no body has a total and no time to first byte,
/// and a unit that dialled nothing made no attempt.
#[tokio::test]
async fn a_unit_that_wrote_nothing_has_no_ttft() {
    let rig = Rig::new(None).await;
    let key = rig.open(1);
    rig.answered(key, 200, None, 9_000_000, 0);
    let record = rig.seal(key, Outcome::Completed).await;
    assert_eq!(record.unit.status, 200);
    assert_eq!(record.unit.ttft_us, 0, "no body was written");
    assert!(
        record.unit.total_us > 0,
        "the total is measured on every unit"
    );
    assert_eq!(
        record.unit.attempts_total, 0,
        "a unit that dialled nothing made no attempt"
    );
}

/// AUDIT-STATUS (`docs/audit-link-v1.md`: "`attempts_total` counts every attempt"): a served
/// unit whose walk reported two dials that no journal tap saw seals both, the first moved on and
/// the last answered; a unit whose dials the tap saw is never counted twice.
#[tokio::test]
async fn a_served_unit_seals_the_dials_its_walk_reported() {
    use busbar_kernel_egress::ports::{Dispatched, Journal};
    let rig = Rig::new(None).await;
    let key = rig.open(1);
    rig.answered(key, 200, Some(1_000_000), 2_000_000, 2);
    let record = rig.seal(key, Outcome::Completed).await;
    assert_eq!(
        record.unit.status, 200,
        "the status the caller was answered"
    );
    assert_eq!(record.unit.attempts_total, 2, "two dials, two attempts");
    let kinds: Vec<_> = record
        .unit
        .attempts
        .iter()
        .flatten()
        .map(|attempt| attempt.outcome)
        .collect();
    assert_eq!(
        kinds,
        [AttemptOutcome::Failover, AttemptOutcome::Ok],
        "the first moved on, the last answered"
    );

    let seen = rig.open(2);
    assert_eq!(
        rig.post.dispatched(&Dispatched {
            leg: 0,
            attempt: 1,
            member_set: Text::EMPTY,
            destination: busbar_contract::dest::DestinationId::new(0),
            lane: Some(Text::fixed(DESTINATION)),
            unit: seen,
        }),
        Ok(()),
        "the open unit takes its dispatch facts"
    );
    rig.answered(seen, 200, Some(1_000_000), 2_000_000, 1);
    let record = rig.seal(seen, Outcome::Completed).await;
    assert_eq!(
        record.unit.attempts_total, 1,
        "the dial the tap saw is the one the walk reported"
    );
}

/// The money report an admitted native unit's original owner transfers: nothing used, its serving
/// lane as the money keyed it.
fn admitted_report(lane: &str) -> Report {
    Report {
        usage: busbar_contract::billing::ExactUsage::default(),
        fee_count: 0,
        lane: lane.to_owned(),
        attribution: String::new(),
    }
}

/// AUDIT-MCP-NULL-TARGET (one_path `admit_audit_same_row_every_plane`,
/// `route_one_walk_every_plane`): an admitted native unit whose walk dialled nothing (a handshake
/// request its plane answers alone, a call answered before any dial) sealed no
/// destination, so its `/records` row named neither the plane instance nor the target. It seals
/// the walk its admission resolved; a dial still names the lane it went to; a unit never admitted
/// and never routed still names nothing.
#[tokio::test]
async fn an_admitted_unit_that_dialled_nothing_names_its_instance_and_target() {
    use busbar_kernel_egress::ports::{Dispatched, Journal};
    const WALK: &str = "mcp\u{1f}probe";
    const LOCAL: &str = "mcp\u{1f}";
    let rig = Rig::new(None).await;

    let call = rig.open(1);
    let record = rig
        .seal_admitted(
            call,
            Outcome::Completed,
            Some((WALK, &admitted_report(WALK))),
        )
        .await;
    assert_eq!(
        record.what.destination.as_deref(),
        Some(WALK),
        "an admitted unit that dialled nothing names the walk it was admitted to"
    );
    assert_eq!(
        busbar_kernel_ledger::cost::split_plane_lane(
            record.what.destination.as_deref().unwrap_or_default()
        ),
        ("mcp", "probe"),
        "the sealed lane names the plane instance and the target"
    );

    let alone = rig.open(2);
    let record = rig
        .seal_admitted(
            alone,
            Outcome::Completed,
            Some((LOCAL, &admitted_report(LOCAL))),
        )
        .await;
    assert_eq!(
        record.what.destination.as_deref(),
        Some(LOCAL),
        "a unit its plane answered alone names its plane instance"
    );

    let dialled = rig.open(3);
    assert_eq!(
        rig.post.dispatched(&Dispatched {
            leg: 0,
            attempt: 1,
            member_set: Text::EMPTY,
            destination: busbar_contract::dest::DestinationId::new(0),
            lane: Some(Text::fixed("mcp\u{1f}probe-b")),
            unit: dialled,
        }),
        Ok(()),
        "the open unit takes its dispatch facts"
    );
    let record = rig
        .seal_admitted(
            dialled,
            Outcome::Completed,
            Some((WALK, &admitted_report(WALK))),
        )
        .await;
    assert_eq!(
        record.what.destination.as_deref(),
        Some("mcp\u{1f}probe-b"),
        "a dial names the lane it went to, over the admitted walk"
    );

    let refused = rig.open(4);
    let record = rig
        .seal(
            refused,
            Outcome::Refused(StepName::Approve, ReasonCode::ScopeDenied),
        )
        .await;
    assert_eq!(
        record.what.destination, None,
        "a unit never admitted and never routed names nothing"
    );
}
