// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use busbar_contract::records::{LaneTokens, VirtualKey};
use busbar_kernel::cost::CostBasis;
use busbar_kernel::governance::{budget_window, GovState, LimitBlocked, WINDOW_TOTAL};
use busbar_kernel::persistence;
use busbar_kernel::rate_apply::RateEpoch;
use busbar_kernel_ledger::cost::{
    price_in_view, Author, History, LaneClass, LedgerEntry, PriceEntryDraft, RateCard,
};

#[path = "../src/tests/real_store.rs"]
mod real_store;

/// THE COLD PATH (M10 switch; designer 1A-switch SW-DIFF2 MUST-CHECK, 17:23): `GovState::
/// flush_budgets` is a no-op at the tip, so a case that persisted its spend through it now persists
/// it as the node does: every applier hands its money tail to the process's ONE sink
/// (`seam::install_sink`; boot installs the node's tail book), and the node's money writer commits
/// the handed tails in its tick (`MoneyWriter::tick`, this node's rows). Every read after it goes
/// through the one reader (frozen shared base + every node's rows), as a restart's does.
mod cold {
    use std::sync::{Arc, Mutex};

    use busbar_kernel::governance::batch::final_flush::commit::{
        MoneyLatch, MoneyWriter, TailId, TickEnd,
    };
    use busbar_kernel::governance::batch::seam::{self, Built};
    use busbar_kernel::governance::GovState;
    use busbar_kernel::persistence::boot_identity::{live, publish_live, BootIdentity};
    use busbar_kernel::persistence::facade::CoreStore;

    /// This process's node: its money writer and its correction rows.
    pub const NODE: u64 = 1;

    /// A restarted process: a fresh journal node that hydrates (`GovState::hydrate_node_budgets`)
    /// and never writes here (FX-B8: the shared-row `hydrate_budgets_async` is deleted).
    pub const RESTARTED: u64 = 2;

    /// Every tail handed in this process since the last take (the sink's book).
    static TAILS: Mutex<Vec<Built>> = Mutex::new(Vec::new());

    /// Install the process's one tail sink (once) and drop what an earlier case left in it: the
    /// cases that spend hold the serial lock, so what is handed from here on is this case's.
    pub fn sink() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            seam::install_sink(Arc::new(|built: Built| {
                TAILS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(built);
            }))
            .expect("this test process's one tail sink");
        });
        TAILS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// The node's money writer over one case's store.
    pub struct Node {
        writer: MoneyWriter,
        next: u64,
    }

    impl Node {
        /// Take [`NODE`] on `store` (fresh per case) and publish it as this process's live node
        /// once (boot does; a correction is written as the live node).
        pub async fn open(store: &Arc<CoreStore>) -> Self {
            if live().is_none() {
                let identity = BootIdentity::new(Arc::clone(store)).expect("a boot identity");
                use busbar_kernel::persistence::node_identity as nid;
                let node = nid::NodeIdentity {
                    stable: nid::ephemeral().expect("a stable node id"),
                    source: nid::StableSource::Ephemeral,
                    incarnation: NODE,
                };
                publish_live(Arc::new(identity), node, "dated-budget".to_string());
            }
            let latch = MoneyLatch::new(1 << 20, tokio::time::Instant::now());
            let writer = MoneyWriter::open(Arc::clone(store), NODE, latch)
                .await
                .expect("a fresh node opens its money writer");
            Self { writer, next: 0 }
        }

        /// THE COLD COMMIT, as a running node makes it: ONE MONEY TICK (`money_tails` commit: a
        /// new money generation begins, every tail handed since the last tick is committed, none
        /// refused, and the committed watermark passes every change stamped before the tick), then
        /// the housekeeping tick's release on `gov` (`GovState::release_tailed_budgets`): the
        /// cells' committed counts are no longer this node's debt. A correction leaning on counts
        /// still in memory waits for exactly this watermark (SW-CORR), so a commit that skipped it
        /// would leave every later correction waiting past the money stall limit.
        pub async fn commit(&mut self, gov: &GovState) {
            let closed = seam::advance_generation();
            let built = std::mem::take(
                &mut *TAILS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            assert!(!built.is_empty(), "the spend handed money tails");
            let tails: Vec<(TailId, _)> = built
                .into_iter()
                .map(|one| {
                    let id = TailId(self.next);
                    self.next += 1;
                    (id, one.tail.expect("every tail builds"))
                })
                .collect();
            let handed = tails.len();
            let outcome = self.writer.tick(tails).await;
            assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
            assert!(outcome.refused.is_empty(), "no tail refused: {outcome:?}");
            assert_eq!(
                outcome.committed.len(),
                handed,
                "every tail committed: {outcome:?}"
            );
            assert_eq!(self.writer.pending(), 0, "nothing held uncommitted");
            seam::mark_committed(closed.saturating_add(1));
            gov.release_tailed_budgets();
        }
    }
}

struct Holder(Mutex<Arc<History>>, std::sync::atomic::AtomicBool);

impl RateEpoch for Holder {
    fn era_at(&self, at_ms: u64) -> busbar_kernel_ledger::cost::RawRateEra {
        use busbar_kernel_ledger::cost::RawRateEra;
        let history = self.0.lock().unwrap().clone();
        let view = history.current();
        view.entry_at(at_ms).map_or(RawRateEra::legacy(0), |entry| {
            if self.1.load(std::sync::atomic::Ordering::Relaxed) {
                RawRateEra::entry(entry.effective_from(), entry.id())
            } else {
                RawRateEra::legacy(entry.effective_from())
            }
        })
    }

    fn effective_from_at(&self, at_ms: u64) -> u64 {
        let history = self.0.lock().unwrap().clone();
        let view = history.current();
        view.entry_at(at_ms).map_or(0, |e| e.effective_from())
    }

    fn history(&self) -> Option<Arc<History>> {
        Some(self.0.lock().unwrap().clone())
    }
}

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[path = "../../busbar/src/tests/kernel_application/external_dated_budget_raw.rs"]
mod raw_provenance;

async fn holder_opening(card: RateCard) -> (&'static Holder, tokio::sync::MutexGuard<'static, ()>) {
    static HOLDER: std::sync::OnceLock<&'static Holder> = std::sync::OnceLock::new();
    let serial = SERIAL.lock().await;
    cold::sink();
    declare_fallback_sum();
    let holder = *HOLDER.get_or_init(|| {
        let opening = Arc::new(History::opening(history_card(0.0), 0));
        let holder: &'static Holder = Box::leak(Box::new(Holder(
            Mutex::new(opening),
            std::sync::atomic::AtomicBool::new(false),
        )));
        busbar_kernel::preflight::publish_root_rows(busbar_kernel::preflight::RootInstall {
            rate_epoch: Some(holder),
            ..Default::default()
        });
        holder
    });
    *holder.0.lock().unwrap() = Arc::new(History::opening(card, 0));
    holder.1.store(false, std::sync::atomic::Ordering::Relaxed);
    (holder, serial)
}

/// The sum these cases read back by name (`DerivedUsage::unit_count`): the plane that owns the bare
/// lanes declares it over the classes these cases ledger, as a plane image states it
/// (`D_LEDGER_SUM`). Core derives no sum of its own. Installing it again changes nothing.
fn declare_fallback_sum() {
    use busbar_kernel::governance::units::{install_unit_sums, UnitSum};
    install_unit_sums(vec![UnitSum {
        name: "tokens".into(),
        plane: "dated-budget-fallback".into(),
        fallback: true,
        classes: ["input", "output", "cache_read", "cache_write"]
            .map(Box::<str>::from)
            .into(),
    }])
    .expect("the fallback plane's sum installs");
}

/// Core derives no unit sum of its own: with no plane image's declaration installed, the name
/// the 1.5.5 caps used is no unit, nothing counts toward it, and the unit list does not name it.
/// Run in a fresh process, so no other case's declaration is installed.
#[tokio::test]
async fn core_derives_no_unit_sum_of_its_own() {
    use busbar_kernel::governance::units::{counts_toward, each_unit_name, is_sum, unit_name};
    const CHILD: &str = "BUSBAR_CORE_DERIVES_NO_UNIT_SUM_OF_ITS_OWN";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "core_derives_no_unit_sum_of_its_own",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .expect("run the case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    assert_eq!(unit_name("tokens"), None);
    assert!(!is_sum("tokens"));
    assert!(!counts_toward("tokens", "m", "input"));
    let mut listed = false;
    each_unit_name(|name| listed |= name == "tokens");
    assert!(!listed, "the unit list names no sum no plane declared");
}

fn history_card(input_micros: f64) -> RateCard {
    RateCard::from_micro_rates([(LaneClass::new("m", "input"), input_micros)], 0)
}

/// The card prices `input` at `input_nanos` nano-units per unit, `output` and `cache_read` at 0 and
/// `cache_write` at the input rate (the four cells this fixture priced
/// before, at the same rates).
fn cost(input_nanos: u64, cap: u64) -> CostBasis {
    use busbar_kernel::config::groups::{LimitCfg, LimitMetric, LimitWindow};
    let card = BTreeMap::from([(
        "m".to_string(),
        busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, input_nanos),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, input_nanos),
        ]),
    )]);
    let groups = BTreeMap::from([(
        "team".to_string(),
        busbar_kernel::config::GroupCfg {
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Budget,
                amount: cap,
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    CostBasis::resolve_parts(Some(&card), 0, &groups)
}

fn input(n: u64) -> BTreeMap<String, u64> {
    BTreeMap::from([("input".to_string(), n)])
}

#[tokio::test]
async fn a_card_edit_mid_window_prices_every_budget_read_and_the_gate_at_the_card_in_force() {
    let (holder, _serial) = holder_opening(history_card(20.0)).await;

    let store = real_store::core().await;
    let mut node = cold::Node::open(&store).await;
    let key = VirtualKey {
        id: "vk_dated".to_string(),
        generation_hash: "hash-dated".to_string(),
        name: "dated".to_string(),
        enabled: true,
        group: Some("team".to_string()),
        ..Default::default()
    };
    store.identity().put_key(&key).await.unwrap();
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    let now = busbar_kernel::store::now();

    let before = cost(20_000, 1_300);
    gov.try_admit(&before, &key, "", now)
        .expect("under the cap");
    gov.record_usage(&before, &key, "", "m", &input(300_000), now);

    let edit_ms = busbar_kernel::store::now_ms();
    {
        let mut history = holder.0.lock().unwrap();
        let mut next = History::clone(&history);
        next.append(PriceEntryDraft {
            effective_from: edit_ms,
            effective_until: None,
            rate_card: history_card(10.0),
            appended_at: edit_ms,
            author: Author::Config { policy_epoch: 1 },
        });
        *history = Arc::new(next);
    }
    std::thread::sleep(std::time::Duration::from_millis(2));
    let after = cost(10_000, 1_300);
    gov.try_admit(&after, &key, "", now)
        .expect("600 spent, under the cap");
    gov.record_usage(&after, &key, "", "m", &input(900_000), now);

    let reference = {
        let history = holder.0.lock().unwrap().clone();
        price_in_view(
            &[
                LedgerEntry::new("m", 0).with_whole("input", 300_000),
                LedgerEntry::new("m", edit_ms).with_whole("input", 900_000),
            ],
            &history.current(),
        )
        .unwrap()
        .minor_i64()
        .unwrap()
    };
    assert_eq!(reference, 1_500, "the dated read of the worked example");

    let team = &after.group_named("team").expect("configured").buckets[0];
    let group_read = gov
        .derived_bucket_usage_async(&after, &team.bucket_id, team.window, true, now)
        .await
        .expect("priced");
    assert_eq!(
        group_read.spend_cents, reference,
        "GET /groups/team/usage and the group spend gauge (1,200 = the current card repricing the \
         window's first 300,000 tokens)"
    );
    let key_read = gov
        .usage_for_async(&after, &key.id, now)
        .await
        .expect("priced")
        .expect("the key exists");
    assert_eq!(
        key_read.spend_cents, reference,
        "GET /keys/vk_dated/usage and the key spend gauge"
    );
    let hook = gov.budget_state(&after, &key, now);
    let team_hook = hook
        .iter()
        .find(|b| b.bucket_id == team.bucket_id)
        .expect("the hook view includes the configured team's budget");
    assert_eq!(team_hook.budget_group.as_deref(), Some("team"));
    assert_eq!(
        team_hook.remaining_micros,
        Some(0),
        "the dated spend leaves the team's hook view no headroom"
    );
    assert!(
        hook.iter()
            .all(|b| b.spend_micros_at_current_rate == reference * 10_000),
        "the hook seam's budget_state: {hook:?}"
    );

    match gov.try_admit(&after, &key, "", now) {
        Err(LimitBlocked::Limit { metric, group, .. }) => {
            assert_eq!((metric, group.as_str()), ("budget", "team"));
        }
        other => panic!("the gate must refuse on the dated 1,500: {other:?}"),
    }

    // THE COLD COMMIT (was `flush_budgets`, a no-op at the tip): the node's money writer commits
    // the window's spend; the store answers it through the one reader.
    node.commit(&gov).await;
    let window = busbar_kernel::governance::budget_window(team.window, now);
    let totals = busbar_kernel::governance::batch::bucket_totals(&store, &team.bucket_id, window)
        .await
        .unwrap();
    assert!(
        totals.deficits.is_empty(),
        "nothing reads below zero: {:?}",
        totals.deficits
    );
    let row = totals.plain;
    assert_eq!(row.lanes.len(), 1, "{row:?}");
    assert_eq!(row.lanes[0].lane, "m", "{row:?}");
    let stored = busbar_contract::count::Count::from_stored(
        row.lanes[0].usage_units.get("input").copied().unwrap_or(0),
        row.lanes[0].scale,
    )
    .expect("a stored count decodes");
    assert_eq!(
        stored.micros(),
        busbar_contract::Count::from(1_200_000u64).micros(),
        "300,000 + 900,000 input committed, exactly: {row:?}"
    );
}

fn edit_card(holder: &Holder, card: RateCard) {
    let at = busbar_kernel::store::now_ms();
    let mut history = holder.0.lock().unwrap();
    let mut next = History::clone(&history);
    next.append(PriceEntryDraft {
        effective_from: at,
        effective_until: None,
        rate_card: card,
        appended_at: at,
        author: Author::Config { policy_epoch: 1 },
    });
    *history = Arc::new(next);
    drop(history);
    std::thread::sleep(std::time::Duration::from_millis(2));
}

#[tokio::test]
async fn a_clean_restart_after_a_card_edit_keeps_identical_money_and_headroom() {
    let (holder, _serial) = holder_opening(history_card(20.0)).await;
    let store = real_store::core().await;
    let mut node = cold::Node::open(&store).await;
    let key = team_key(store.as_ref(), "vk_restart").await;
    let now = busbar_kernel::store::now();
    let reads = async |gov: &GovState, cost: &CostBasis| {
        let team = &cost.group_named("team").expect("configured").buckets[0];
        let group = (gov
            .derived_bucket_usage_async(cost, &team.bucket_id, team.window, true, now)
            .await)
            .expect("priced")
            .spend_cents;
        let own = (gov.usage_for_async(cost, &key.id, now).await)
            .expect("priced")
            .expect("exists")
            .spend_cents;
        let headroom: Vec<_> = (gov.budget_state(cost, &key, now).into_iter())
            .map(|b| (b.bucket_id, b.remaining_micros))
            .collect();
        (group, own, headroom)
    };

    let before = cost(20_000, 1_000_000);
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    gov.try_admit(&before, &key, "", now).expect("admits");
    gov.record_usage(&before, &key, "", "m", &input(300_000), now);
    edit_card(holder, history_card(10.0));
    let after = cost(10_000, 1_000_000);
    gov.try_admit(&after, &key, "", now).expect("admits");
    gov.record_usage(&after, &key, "", "m", &input(900_000), now);
    let seen = reads(&gov, &after).await;
    assert_eq!((seen.0, seen.1), (1_500, 1_500), "the dated figure");
    // THE COLD COMMIT (was `flush_budgets`, a no-op at the tip): the node commits the spend.
    node.commit(&gov).await;
    drop(gov);

    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    let cold = reads(&gov, &after).await;
    assert_eq!((cold.0, cold.1), (seen.0, seen.1), "read from the store");
    gov.hydrate_node_budgets(&after, cold::RESTARTED, now)
        .await
        .expect("hydrate");
    assert_eq!(
        reads(&gov, &after).await,
        seen,
        "read from the hydrated cells"
    );
}

fn row(tokens: u64) -> busbar_contract::records::UsageLedger {
    busbar_contract::records::UsageLedger {
        requests: 1,
        billable_requests: 1,
        lanes: vec![LaneTokens {
            scale: 0,
            lane: "m".to_string(),
            usage_units: BTreeMap::from([("input".to_string(), i128::from(tokens))]),
        }],
    }
}

#[tokio::test]
async fn a_lane_added_mid_window_keeps_its_budget_after_restart() {
    use busbar_kernel_ledger::cost::MoneyError;

    let opening = RateCard::from_micro_rates([(LaneClass::new("other", "input"), 20.0)], 0);
    let (holder, _serial) = holder_opening(opening).await;
    let store = real_store::core().await;
    let mut node = cold::Node::open(&store).await;
    let key = team_key(store.as_ref(), "vk_added_lane").await;
    let now = busbar_kernel::store::now().saturating_sub(1);
    edit_card(holder, history_card(10.0));
    let cost = cost(10_000, 1_000);
    let team = &cost.group_named("team").expect("configured").buckets[0];

    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    gov.try_admit(&cost, &key, "", now).expect("admits");
    gov.record_usage(&cost, &key, "", "m", &input(300_000), now);
    // THE COLD COMMIT (was `flush_budgets`, a no-op at the tip).
    node.commit(&gov).await;
    drop(gov);

    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    gov.hydrate_node_budgets(&cost, cold::RESTARTED, now)
        .await
        .unwrap();
    gov.try_admit(&cost, &key, "", now)
        .expect("the later card prices all recorded usage, below the cap");
    let usage = gov
        .derived_bucket_usage_async(&cost, &team.bucket_id, team.window, true, now)
        .await
        .unwrap();
    assert_eq!(usage.spend_cents, 300);
    drop(gov);

    // THE COLD PATH: the window's 300,000 (card B's dated entry) are this node's committed rows,
    // not the shared row, and the shared base row written below ADDS to them in the one reader.
    // So each base is what the 1.5.5 aggregate held beyond the node's 300,000, and the reader
    // reads exactly the aggregate the case names: 300,001 (a positive undated 1), or 300,000 with
    // an explicitly stored zero-valued class (no undated count, one stored zero).
    let mut explicit_zero = row(0);
    explicit_zero.lanes[0]
        .usage_units
        .insert("output".into(), 0);
    for (aggregate, plain_input, remainder) in [
        (row(1), 300_001u64, "a positive undated count"),
        (
            explicit_zero,
            300_000u64,
            "an explicitly stored zero-valued class",
        ),
    ] {
        store
            .ledger()
            .put_usage(&team.bucket_id, budget_window(team.window, now), &aggregate)
            .await
            .unwrap();
        let totals = busbar_kernel::governance::batch::bucket_totals(
            &store,
            &team.bucket_id,
            budget_window(team.window, now),
        )
        .await
        .unwrap();
        let read = totals
            .plain
            .lanes
            .iter()
            .filter(|lane| lane.lane == "m")
            .map(|lane| {
                busbar_contract::count::Count::from_stored(
                    lane.usage_units.get("input").copied().unwrap_or(0),
                    lane.scale,
                )
                .expect("a stored count decodes")
                .micros()
            })
            .sum::<i128>();
        assert_eq!(
            read,
            busbar_contract::Count::from(plain_input).micros(),
            "{remainder}: the one reader reads the aggregate the case names"
        );
        let gov = GovState::new_with_core(store.clone(), None, None)
            .await
            .unwrap();
        gov.hydrate_node_budgets(&cost, cold::RESTARTED, now)
            .await
            .unwrap();
        let result = gov
            .derived_bucket_usage_priced_async(&cost, &team.bucket_id, team.window, true, now)
            .await
            .unwrap();
        assert!(
            matches!(result, Err(MoneyError::LaneUnpriced { lane, .. }) if lane == "m"),
            "{remainder} still requires a price on the opening card"
        );
    }
}

#[tokio::test]
async fn a_durable_row_prices_as_the_cell_hydrated_from_it_after_a_card_edit() {
    let (holder, _serial) = holder_opening(history_card(20.0)).await;

    let store = real_store::core().await;
    let key = VirtualKey {
        id: "vk_durable".to_string(),
        generation_hash: "hash-durable".to_string(),
        name: "durable".to_string(),
        enabled: true,
        group: Some("team".to_string()),
        ..Default::default()
    };
    store.identity().put_key(&key).await.unwrap();
    let now = busbar_kernel::store::now();
    let current = cost(10_000, 1_000_000);
    let team = &current.group_named("team").expect("configured").buckets[0];
    let key_window = budget_window(WINDOW_TOTAL, now);
    let team_window = budget_window(team.window, now);
    store
        .ledger()
        .put_usage(&key.id, key_window, &row(300_000))
        .await
        .unwrap();
    store
        .ledger()
        .put_usage(&team.bucket_id, team_window, &row(300_000))
        .await
        .unwrap();

    let edit_ms = busbar_kernel::store::now_ms();
    {
        let mut history = holder.0.lock().unwrap();
        let mut next = History::clone(&history);
        next.append(PriceEntryDraft {
            effective_from: edit_ms,
            effective_until: None,
            rate_card: history_card(10.0),
            appended_at: edit_ms,
            author: Author::Config { policy_epoch: 1 },
        });
        *history = Arc::new(next);
    }

    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    let reads = async |gov: &GovState| {
        let key_read = gov
            .usage_for_async(&current, &key.id, now)
            .await
            .expect("priced")
            .expect("the key exists")
            .spend_cents;
        let team_read = gov
            .derived_bucket_usage_async(&current, &team.bucket_id, team.window, true, now)
            .await
            .expect("priced")
            .spend_cents;
        (key_read, team_read)
    };

    let from_store = reads(&gov).await;
    gov.hydrate_node_budgets(&current, cold::RESTARTED, now)
        .await
        .expect("hydrate");
    let from_cell = reads(&gov).await;

    assert_eq!(
        from_cell,
        (600, 600),
        "the hydrated cell prices era zero at the card in force when the window opened"
    );
    assert_eq!(
        from_store, from_cell,
        "a read that reaches the store must answer what the cell hydrated from it answers \
         (300 = the current card repricing the stored window)"
    );
}

fn fee_cost(fee_cents: i64) -> CostBasis {
    let card = BTreeMap::from([(
        "m".to_string(),
        busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
        ]),
    )]);
    let groups = BTreeMap::from([(
        "team".to_string(),
        busbar_kernel::config::GroupCfg {
            enabled: true,
            ..Default::default()
        },
    )]);
    CostBasis::resolve_parts(Some(&card), fee_cents, &groups)
}

fn fee_card(fee_cents: i64) -> RateCard {
    RateCard::from_micro_rates([(LaneClass::new("m", "input"), 1.0)], fee_cents)
}

#[tokio::test]
async fn a_fee_refund_returns_the_fee_of_the_era_its_request_was_charged_in() {
    let (holder, _serial) = holder_opening(fee_card(5)).await;

    let store = real_store::core().await;
    let mut node = cold::Node::open(&store).await;
    let key = VirtualKey {
        id: "vk_era_refund".to_string(),
        generation_hash: "hash-era-refund".to_string(),
        name: "era-refund".to_string(),
        enabled: true,
        group: Some("team".to_string()),
        ..Default::default()
    };
    store.identity().put_key(&key).await.unwrap();
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    let now = busbar_kernel::store::now();

    let before = fee_cost(5);
    let a = (gov.try_admit(&before, &key, "", now)).expect("A admits at fee 5");

    let edit_ms = busbar_kernel::store::now_ms();
    {
        let mut history = holder.0.lock().unwrap();
        let mut next = History::clone(&history);
        next.append(PriceEntryDraft {
            effective_from: edit_ms,
            effective_until: None,
            rate_card: fee_card(10),
            appended_at: edit_ms,
            author: Author::Config { policy_epoch: 1 },
        });
        *history = Arc::new(next);
    }
    std::thread::sleep(std::time::Duration::from_millis(2));
    let after = fee_cost(10);
    gov.try_admit(&after, &key, "", now)
        .expect("B admits at fee 10");
    let spend = async |gov: &GovState| {
        (gov.usage_for_async(&after, &key.id, now).await)
            .expect("priced")
            .expect("the key exists")
            .spend_cents
    };
    assert_eq!(spend(&gov).await, 15, "A's 5 and B's 10");

    gov.refund_charge(a.charge());
    assert_eq!(spend(&gov).await, 10, "A's fee came back; B's 10 is owed");

    // THE COLD COMMIT (was `flush_budgets`, a no-op at the tip): A's admission ends (its charge
    // is reported at its grant's drop, net at end), and the node commits A's charge and refund
    // and B's charge.
    drop(a);
    node.commit(&gov).await;
    drop(gov);
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    assert_eq!(spend(&gov).await, 10, "read from the store after restart");
    gov.hydrate_node_budgets(&after, cold::RESTARTED, now)
        .await
        .expect("hydrate");
    assert_eq!(spend(&gov).await, 10, "read from the hydrated cell");
}

#[tokio::test]
async fn a_plane_fee_edit_prices_each_admission_at_the_plane_fee_in_force() {
    use busbar_kernel_ledger::cost::{PlaneFees, PLANE_LANE_SEP};
    let fees = |per_request| {
        busbar_kernel::config::PlaneFeesMap::from([(
            "tp".to_string(),
            PlaneFees {
                per_request,
                per_session: 0,
            },
        )])
    };
    let card = |per_request| {
        let fees = fees(per_request);
        fee_card(0).with_plane_fees(fees.iter().map(|(p, f)| (p.as_str(), *f)))
    };
    let (holder, _serial) = holder_opening(card(1)).await;

    let store = real_store::core().await;
    let key = VirtualKey {
        id: "vk_plane_fee_epoch".to_string(),
        generation_hash: "hash-plane-fee-epoch".to_string(),
        name: "plane-fee-epoch".to_string(),
        enabled: true,
        group: Some("team".to_string()),
        ..Default::default()
    };
    store.identity().put_key(&key).await.unwrap();
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    let now = busbar_kernel::store::now();
    let pool = format!("tp{PLANE_LANE_SEP}probe");

    let before = fee_cost(0).with_plane_fees(&fees(1));
    gov.try_admit(&before, &key, &pool, now)
        .expect("A admits at the plane fee 1");
    let spend = async |gov: &GovState, cost: &CostBasis| {
        (gov.usage_for_async(cost, &key.id, now).await)
            .expect("priced")
            .expect("the key exists")
            .spend_cents
    };
    assert_eq!(
        spend(&gov, &before).await,
        1,
        "A at the opening card's plane fee"
    );

    let edit_ms = busbar_kernel::store::now_ms();
    {
        let mut history = holder.0.lock().unwrap();
        let mut next = History::clone(&history);
        next.append(PriceEntryDraft {
            effective_from: edit_ms,
            effective_until: None,
            rate_card: card(7),
            appended_at: edit_ms,
            author: Author::Config { policy_epoch: 1 },
        });
        *history = Arc::new(next);
    }
    let after = fee_cost(0).with_plane_fees(&fees(7));
    assert_eq!(
        spend(&gov, &after).await,
        1,
        "publishing a card never reprices the request admitted before it"
    );
    std::thread::sleep(std::time::Duration::from_millis(2));
    gov.try_admit(&after, &key, &pool, now)
        .expect("B admits at the plane fee 7");
    assert_eq!(
        spend(&gov, &after).await,
        8,
        "each request at the plane fee in force when it was admitted (2 = opening forever, 14 = \
         newest card)"
    );
}

async fn metered(store: &persistence::facade::CoreStore, key_id: &str, at: u64, n: u64, era: u64) {
    store
        .ledger()
        .add_metering(&busbar_contract::records::MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: key_id.to_string(),
            bucket: busbar_kernel::governance::metering_bucket(at),
            lane: "m".to_string(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: era,
            usage_units: BTreeMap::from([("input".to_string(), i128::from(n))]),
        })
        .await
        .unwrap();
}

async fn team_key(store: &persistence::facade::CoreStore, id: &str) -> VirtualKey {
    let key = VirtualKey {
        id: id.to_string(),
        generation_hash: format!("hash-{id}"),
        name: id.to_string(),
        enabled: true,
        group: Some("team".to_string()),
        ..Default::default()
    };
    store.identity().put_key(&key).await.unwrap();
    key
}

#[tokio::test]
async fn a_correction_lands_in_its_units_own_window_and_card_entry() {
    use busbar_kernel::governance::{metering_bucket, Adjustment, UsageAdjustment};
    let (holder, _serial) = holder_opening(history_card(20.0)).await;

    let store = real_store::core().await;
    let mut node = cold::Node::open(&store).await;
    let key = team_key(store.as_ref(), "vk_own_epoch").await;
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    let today = busbar_kernel::store::now();
    let yesterday = today - 86_400;

    let card_a = cost(20_000, 1_000_000);
    gov.record_usage(&card_a, &key, "", "m", &input(300_000), yesterday);
    metered(store.as_ref(), &key.id, yesterday, 300_000, 0).await;
    // THE COLD COMMIT (was `flush_budgets`, a no-op at the tip): yesterday's spend is committed.
    node.commit(&gov).await;

    let edit_ms = busbar_kernel::store::now_ms();
    {
        let mut history = holder.0.lock().unwrap();
        let mut next = History::clone(&history);
        next.append(PriceEntryDraft {
            effective_from: edit_ms,
            effective_until: None,
            rate_card: history_card(10.0),
            appended_at: edit_ms,
            author: Author::Config { policy_epoch: 1 },
        });
        *history = Arc::new(next);
    }
    std::thread::sleep(std::time::Duration::from_millis(2));
    let card_b = cost(10_000, 1_000_000);
    gov.record_usage(&card_b, &key, "", "m", &input(100_000), today);
    metered(store.as_ref(), &key.id, today, 100_000, edit_ms).await;

    let delta = BTreeMap::from([("input".to_string(), -100_000i64)]);
    let correction = Adjustment {
        key_id: &key.id,
        set: "",
        lane: "m",
        entry_era: 0,
        entry_id: None,
        rate_card_epoch_ms: yesterday * 1_000,
        delta: &delta,
        now: today,
    };
    gov.adjust_usage_async(&card_b, &correction)
        .await
        .expect("the store reads")
        .expect("the correction lands in its unit's own window and card entry");
    // THE COLD COMMIT (was `flush_budgets`): today's spend is committed too.
    node.commit(&gov).await;

    let team = &card_b.group_named("team").expect("configured").buckets[0];
    let window = async |at: u64| {
        let read = gov
            .derived_bucket_usage_async(&card_b, &team.bucket_id, team.window, true, at)
            .await
            .expect("priced");
        (read.unit_count("tokens"), read.spend_cents)
    };
    assert_eq!(
        window(yesterday).await,
        (busbar_contract::Count::from(200_000u64), 400),
        "yesterday's window holds the corrected unit, priced at A"
    );
    assert_eq!(
        window(today).await,
        (busbar_contract::Count::from(100_000u64), 100),
        "today's window is not the unit's: untouched"
    );
    let key_read = gov
        .usage_for_async(&card_b, &key.id, today)
        .await
        .expect("priced")
        .expect("the key exists");
    assert_eq!(
        (key_read.unit_count("tokens"), key_read.spend_cents),
        (busbar_contract::Count::from(300_000u64), 500),
        "200,000 at A and 100,000 at B (600 = the correction taken off B's segment)"
    );
    assert_eq!(
        gov.usage_adjustments_async(metering_bucket(yesterday))
            .await
            .unwrap(),
        vec![UsageAdjustment {
            key_id: key.id.clone(),
            lane: "m".to_string(),
            era: 0,
            entry_id: None,
            delta: BTreeMap::from([("input".to_string(), -100_000)]),
        }],
        "the metered view carries the correction on the unit's own day"
    );
    assert!(
        gov.usage_adjustments_async(metering_bucket(today))
            .await
            .unwrap()
            .is_empty(),
        "and nothing on today's"
    );
}

#[tokio::test]
async fn a_correction_whose_window_no_longer_holds_its_segment_is_refused_and_moves_nothing() {
    use busbar_kernel::governance::{metering_bucket, Adjustment};
    let (_holder, _serial) = holder_opening(history_card(20.0)).await;

    let store = real_store::core().await;
    // THE NODE (boot takes one and publishes it; a correction is written as the live node).
    let mut node = cold::Node::open(&store).await;
    let key = team_key(store.as_ref(), "vk_gone_epoch").await;
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .unwrap();
    let today = busbar_kernel::store::now();
    let yesterday = today - 86_400;
    let card = cost(20_000, 1_000_000);

    metered(store.as_ref(), &key.id, yesterday, 1_000, 0).await;

    gov.record_usage(&card, &key, "", "m", &input(1_000), today);
    metered(store.as_ref(), &key.id, today, 1_000, 0).await;
    // THE COLD COMMIT: today's spend is committed before the correction is judged, as a running
    // node's money flusher commits it within one interval. On the switch a refusal judged while
    // this node still holds uncommitted counts of a bucket it read waits for one money commit and
    // is judged again (SW-CORR, correction_cells `settle`), and this case runs no flusher beside
    // the correction: what it proves (the refusal, nothing moved) is judged on committed rows.
    node.commit(&gov).await;

    let team = &card.group_named("team").expect("configured").buckets[0];
    let reads = async |gov: &GovState| {
        let key_read = gov
            .usage_for_async(&card, &key.id, today)
            .await
            .expect("priced")
            .expect("the key exists");
        let team_read = gov
            .derived_bucket_usage_async(&card, &team.bucket_id, team.window, true, today)
            .await
            .expect("priced");
        (
            key_read.unit_count("tokens"),
            team_read.unit_count("tokens"),
            team_read.spend_cents,
        )
    };
    assert_eq!(
        reads(&gov).await,
        (
            busbar_contract::Count::from(1_000u64),
            busbar_contract::Count::from(1_000u64),
            2
        )
    );

    let delta = BTreeMap::from([("input".to_string(), -500i64)]);
    let correction = Adjustment {
        key_id: &key.id,
        set: "",
        lane: "m",
        entry_era: 0,
        entry_id: None,
        rate_card_epoch_ms: yesterday * 1_000,
        delta: &delta,
        now: today,
    };
    let refused = gov
        .adjust_usage_async(&card, &correction)
        .await
        .expect("the store reads")
        .expect_err("a correction with nowhere to land in its own window is refused");
    let why = refused.to_string();
    assert!(
        why.contains(&team.bucket_id)
            && why.contains("may not take the \"input\" count below zero"),
        "the refusal names the bucket and why: {why}"
    );

    assert_eq!(
        reads(&gov).await,
        (
            busbar_contract::Count::from(1_000u64),
            busbar_contract::Count::from(1_000u64),
            2
        ),
        "no count moved"
    );
    let gone = store
        .ledger()
        .get_usage(&team.bucket_id, budget_window(team.window, yesterday))
        .await
        .unwrap();
    assert!(
        gone.lanes.is_empty(),
        "yesterday's window gained nothing: {gone:?}"
    );
    for day in [yesterday, today] {
        assert!(
            gov.usage_adjustments_async(metering_bucket(day))
                .await
                .unwrap()
                .is_empty(),
            "no metered adjustment row was written"
        );
    }
}
