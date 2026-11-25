// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// The store-side pause of the source (FlakyStore `before_add`, which matched only the old
/// shared-row correction commit), on the switch: the FIRST commit that writes a correction's
/// audit rows (its `NODE_ADJUSTMENT` partition index of the corrected day) signals `entered` and
/// waits for `release` before it reaches the Store. Every other commit passes straight through.
struct PausedCorrection {
    inner: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    day: u64,
    pause: std::sync::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
}

impl PausedCorrection {
    /// Whether `prepared` writes the correction audit rows of `self.day`.
    fn is_correction(&self, prepared: &busbar_contract::persistence::PreparedCandidate) -> bool {
        let Ok(busbar_contract::persistence::Mutation::Put { address: index, .. }) =
            crate::off_path::governance::persistence::node_cells::family_index_put(
                crate::off_path::governance::correction_cells::NODE_ADJUSTMENT,
                self.day,
            )
        else {
            return false;
        };
        prepared.candidate().mutations.iter().any(|mutation| {
            matches!(
                mutation,
                busbar_contract::persistence::Mutation::Put { address, .. } if *address == index
            )
        })
    }
}

impl busbar_contract::persistence::PersistenceBackend for PausedCorrection {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.inner.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.inner.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.inner.scan(request)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.inner.clock(dataset)
    }
    fn max_commit_bytes(&self) -> Option<usize> {
        self.inner.max_commit_bytes()
    }
    fn commit(
        &self,
        prepared: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        Box::pin(async move {
            let pause = if self.is_correction(&prepared) {
                self.pause
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
            } else {
                None
            };
            if let Some((entered, release)) = pause {
                let _ = entered.send(());
                tokio::time::timeout(std::time::Duration::from_secs(10), release)
                    .await
                    .expect("the paused correction commit is released")
                    .expect("the release is sent, not dropped");
            }
            self.inner.commit(prepared, key).await
        })
    }
}

/// ONE TICK of node `gov` as a running node makes it: the money flusher's tick (`money_tick`: a
/// new generation, the tails committed, the watermark raised), then the housekeeping tick's
/// release of every cell changed only before that watermark (`GovState::release_tailed_budgets`,
/// governance/mod.rs `run_budget_flusher`): its counts are committed, so they are no longer this
/// node's debt. Without the release a cell keeps reading its committed counts as still in memory,
/// and a correction re-judged on a fresh read leans on them past every commit it waits for.
async fn node_tick(writer: &mut MoneyWriter, gov: &GovState, built: Vec<(TailId, MoneyTail)>) {
    money_tick(writer, built).await;
    gov.release_tailed_budgets();
}

// PORTED onto the switch (designer 1A-switch ruling, 24 Nov 20:5x): live money on the admin path.
// Node 1's 100 units are committed by its money writer before either correction runs. The
// source's FORCED interleaving is kept (B9B): node 1's correction reads the shared count and
// builds its candidate, and its commit is held at the Store (`PausedCorrection`) before anything
// lands; node 2's correction then runs to the end over the same count and lands (100 - 60); only
// then is node 1's commit released. It must not land on the count it read: its guards fail, it
// rebuilds from a fresh read (40 left) and is refused `Exceeds`. Node 1's money writer keeps
// ticking throughout, so a correction re-judged after a money commit is never stalled; each tick
// also releases what it committed (`node_tick`), as the running node's housekeeping tick does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_nodes_cannot_both_accept_corrections_beyond_the_shared_count() {
    const INITIAL_INPUT_UNITS: u64 = 100;
    const CORRECTION_INPUT_UNITS: i64 = -60;
    const ACCEPTED_INPUT_UNITS: i64 = 40;
    const MODEL: &str = "m";
    const COORDINATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    const TICK: std::time::Duration = std::time::Duration::from_millis(30);

    let now = crate::store::now();
    let (entered, observed) = tokio::sync::oneshot::channel();
    let (release, resume) = tokio::sync::oneshot::channel();
    let store = crate::writer_takeover::started_over(Arc::new(PausedCorrection {
        inner: crate::real_store::native_backend().await,
        day: crate::governance::metering_bucket(now),
        pause: std::sync::Mutex::new(Some((entered, resume))),
    }))
    .await;
    let key = key("vk_shared_correction_floor", None);
    store.identity().put_key(&key).await.unwrap();
    let first_node = Arc::new(
        GovState::new_with_core(store.core(), None, None)
            .await
            .unwrap(),
    );
    let cm = model(&[]);
    // Node 1 accrues the count; its money writer commits it (the tails its accrual built).
    let capture = seam::capture();
    first_node.record_usage(&cm, &key, "", MODEL, &toks(INITIAL_INPUT_UNITS, 0), now);
    metered(&first_node, &key.id, MODEL, INITIAL_INPUT_UNITS, now).await;
    let mut writer = money_writer(&first_node).await;
    node_tick(&mut writer, &first_node, tails(&capture)).await;
    // Node 2 starts over the committed count.
    let second_node = Arc::new(
        GovState::new_with_core(store.core(), None, None)
            .await
            .unwrap(),
    );
    second_node
        .hydrate_node_budgets(&cm, 9_001, now)
        .await
        .unwrap();

    let correct = |node: Arc<GovState>| {
        let key_id = key.id.clone();
        tokio::spawn(async move {
            let delta = BTreeMap::from([(
                busbar_contract::test_units::UNIT_INPUT.to_string(),
                CORRECTION_INPUT_UNITS,
            )]);
            node.adjust_usage_async(
                &model(&[]),
                &super::super::Adjustment {
                    key_id: &key_id,
                    set: "",
                    lane: MODEL,
                    entry_era: era_now(),
                    entry_id: None,
                    rate_card_epoch_ms: card_epoch_millis(now),
                    delta: &delta,
                    now,
                },
            )
            .await
        })
    };
    let deadline = tokio::time::Instant::now() + COORDINATION_TIMEOUT;
    // Node 1's correction reaches the Store after its validation reads, and is held there.
    let first = correct(first_node.clone());
    let mut observed = observed;
    loop {
        match tokio::time::timeout(TICK, &mut observed).await {
            Ok(paused) => {
                paused.expect("the first correction reaches the store after its validation reads");
                break;
            }
            Err(_) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the first correction reaches the store within the coordination timeout"
                );
                assert!(
                    !first.is_finished(),
                    "the first correction answered before its commit reached the store"
                );
                node_tick(&mut writer, &first_node, Vec::new()).await;
            }
        }
    }
    // Node 2's correction runs to the end while node 1's commit is held.
    let second = correct(second_node.clone());
    while !second.is_finished() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the second correction answers while the first is held"
        );
        tokio::time::sleep(TICK).await;
        node_tick(&mut writer, &first_node, Vec::new()).await;
    }
    assert!(!first.is_finished(), "the first correction is still held");
    let second = second.await.unwrap().unwrap();
    // Only now is node 1's commit released; it was built on the count node 2 already corrected.
    release
        .send(())
        .expect("the held correction waits for its release");
    while !first.is_finished() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the released correction answers within the coordination timeout"
        );
        tokio::time::sleep(TICK).await;
        node_tick(&mut writer, &first_node, Vec::new()).await;
    }
    let first = first.await.unwrap().unwrap();

    assert!(
        matches!(
            (&first, &second),
            (Err(super::super::AdjustRefused::Exceeds { .. }), Ok(()))
        ),
        "exactly one correction may consume the shared count: the one that landed first keeps it, \
         the held one is refused on a fresh read: {first:?}, {second:?}"
    );
    let accepted = first_node
        .usage_adjustments_async(crate::governance::metering_bucket(now))
        .await
        .unwrap();
    assert_eq!(accepted.len(), 1);
    assert_eq!(
        accepted[0]
            .delta
            .get(busbar_contract::test_units::UNIT_INPUT)
            .copied(),
        Some(i128::from(CORRECTION_INPUT_UNITS))
    );
    // THE ONE reader (frozen shared base + every node's rows + every correction row), not the
    // frozen shared row, which nothing writes on the switch.
    assert_eq!(
        crate::governance::batch::bucket_totals(&store.core(), &key.id, 0)
            .await
            .unwrap()
            .plain
            .tokens_for_whole_test(MODEL),
        Some(u64::try_from(ACCEPTED_INPUT_UNITS).unwrap())
    );
    drop(capture);
}

#[tokio::test]
async fn correction_only_hydration_registers_its_group_for_reclamation() {
    const GROUP: &str = "correction-only";
    const MODEL: &str = "m";
    const REQUEST_CAP: u64 = 1;
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let cm = model(&[(
        GROUP,
        group_cfg(
            None,
            true,
            vec![limit(
                LimitMetric::Requests,
                REQUEST_CAP,
                Some(LimitWindow::Total),
            )],
        ),
    )]);
    let key = key("vk_correction_only_owner", Some(GROUP));
    let now = crate::store::now();
    store.identity().put_key(&key).await.unwrap();
    metered(&gov, &key.id, MODEL, REQUEST_CAP, now).await;
    let delta = BTreeMap::from([(busbar_contract::test_units::UNIT_INPUT.to_string(), 1)]);

    gov.adjust_usage_async(
        &cm,
        &super::super::Adjustment {
            key_id: &key.id,
            set: "",
            lane: MODEL,
            entry_era: era_now(),
            entry_id: None,
            rate_card_epoch_ms: card_epoch_millis(now),
            delta: &delta,
            now,
        },
    )
    .await
    .unwrap()
    .unwrap();

    // THE COLD PATH (blocker 8's cure, SWITCH-FULL-READ-2300.md:115-116: ported to
    // `hydrate_node_budgets` and cold-path assertions). The correction is committed as this node's
    // correction rows and makes no cell (SW-CORR round 2, ledger_adjust `correct_usage_cold`: a
    // cell holding another window, or none, takes it at the next cold read); the cell holding the
    // correction alone is made by hydration (a restarted node, fresh journal node 9_001), which
    // registers its group, so the group's delete reclaims it.
    assert_eq!(
        gov.reclaim_group_cells(GROUP),
        0,
        "the correction made no cell in memory"
    );
    let restarted = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    restarted
        .hydrate_node_budgets(&cm, 9_001, now)
        .await
        .unwrap();
    assert_eq!(restarted.reclaim_group_cells(GROUP), 1);
}

#[tokio::test]
async fn correction_registers_a_second_owner_of_a_shared_legacy_bucket() {
    const ORIGINAL_GROUP: &str = "correction-shared";
    const CORRECTED_GROUP: &str = "correction-shared@total#pool:p";
    const ORIGINAL_POOL: &str = "p@total";
    const MODEL: &str = "m";
    const REQUEST_CAP: u64 = 1;
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let original = model(&[(
        ORIGINAL_GROUP,
        group_cfg(
            None,
            true,
            vec![pooled(
                LimitMetric::Requests,
                REQUEST_CAP,
                LimitWindow::Total,
                ORIGINAL_POOL,
            )],
        ),
    )]);
    let corrected = model(&[(
        CORRECTED_GROUP,
        group_cfg(
            None,
            true,
            vec![limit(
                LimitMetric::Requests,
                REQUEST_CAP,
                Some(LimitWindow::Total),
            )],
        ),
    )]);
    let original_key = key("vk_correction_original_owner", Some(ORIGINAL_GROUP));
    let corrected_key = key("vk_correction_second_owner", Some(CORRECTED_GROUP));
    let now = crate::store::now();
    // THE COLD PATH (blocker 8's cure, SWITCH-FULL-READ-2300.md:115-116): the deleted no-op
    // `flush_budgets` is replaced by what a running node does: its money writer commits the
    // admission's tail and the housekeeping tick releases the cell (clean and idle).
    let mut node = cold_commit::ColdNode::open(&store.core(), 1).await;
    gov.try_admit(&original, &original_key, ORIGINAL_POOL, now)
        .unwrap();
    store.identity().put_key(&corrected_key).await.unwrap();
    metered(&gov, &corrected_key.id, MODEL, REQUEST_CAP, now).await;
    let delta = BTreeMap::from([(busbar_contract::test_units::UNIT_INPUT.to_string(), 1)]);

    gov.adjust_usage_async(
        &corrected,
        &super::super::Adjustment {
            key_id: &corrected_key.id,
            set: "",
            lane: MODEL,
            entry_era: era_now(),
            entry_id: None,
            rate_card_epoch_ms: card_epoch_millis(now),
            delta: &delta,
            now,
        },
    )
    .await
    .unwrap()
    .unwrap();
    node.commit().await;
    gov.release_tailed_budgets();

    assert_eq!(gov.reclaim_group_cells(ORIGINAL_GROUP), 0);
    assert!(gov.try_admit(&corrected, &corrected_key, "", now).is_err());
    assert_eq!(gov.reclaim_group_cells(CORRECTED_GROUP), 1);
}

#[tokio::test]
async fn reclaiming_a_short_group_name_preserves_a_live_delimiter_named_groups_cap() {
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    let name = "team@day#pool:p";
    let cm = model(&[(
        name,
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, 1, Some(LimitWindow::Total))],
        ),
    )]);
    let key = key("vk_delimiter_owner", Some(name));
    let now = 1_700_000_040;
    gov.try_admit(&cm, &key, "", now).unwrap();

    gov.reclaim_group_cells("team");

    assert!(
        gov.try_admit(&cm, &key, "", now).is_err(),
        "removing another group must not reset this live group's request cap"
    );
}

/// A group reclaimed while its money is still on the way to the Store keeps that money owed: on
/// the cold path (FX-SWEEP; the shared-cell flush whose failed write this once held is deleted by
/// FX-B8) the admission's and the usage's tails are built before the reclaim, so the node's money
/// writer commits them after it, once.
#[tokio::test]
async fn reclaim_during_a_failed_flush_keeps_the_retry_owned() {
    let store = Arc::new(FlakyStore::new().await);
    let gov = Arc::new(
        GovState::new_with_core(store.core(), None, None)
            .await
            .unwrap(),
    );
    let cm = minute_fee_model();
    let key = key("vk_reclaim_inflight", Some("g"));
    let now = 1_700_000_040;
    let mut node = cold_commit::ColdNode::open(&store.core(), 1).await;
    gov.try_admit(&cm, &key, "", now).unwrap();
    gov.record_usage(&cm, &key, "", "m", &toks(17, 3), now);
    gov.reclaim_group_cells("g");
    assert!(
        node.commit().await > 0,
        "the money left in tails before the reclaim"
    );

    assert_eq!(
        minute_row(&store.core(), "group:g@minute", now).await,
        (1, 1, 17, 3),
        "the money in flight remains owed after group reclamation"
    );
    assert_eq!(node.commit().await, 0, "an idle tick commits no tail");
    assert_eq!(
        minute_row(&store.core(), "group:g@minute", now).await,
        (1, 1, 17, 3)
    );
}

fn card_epoch_millis(seconds: u64) -> u64 {
    u64::try_from(std::time::Duration::from_secs(seconds).as_millis()).unwrap()
}
