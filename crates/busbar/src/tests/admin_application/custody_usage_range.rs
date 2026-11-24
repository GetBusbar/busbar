// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::records::{MeteringDelta, VirtualKey};
use busbar_contract::test_units::UNIT_INPUT;
use busbar_kernel::cost::CostBasis;
use busbar_kernel::governance::{Adjustment, GovState};
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::root::test_plugins as plugins;

const KEY: &str = "adjustment-range-key";
const LANE: &str = "adjustment-range-model";
const PROVIDER: &str = "adjustment-range-provider";
const DISPLAY_NAME: &str = "adjustment range";

/// The plane's qualified lane for [`LANE`]: where a priced unit is metered and corrected.
fn lane() -> String {
    super::admin_usage_history::llm_lane(LANE)
}

/// The enforcement card: the composed card, whose lanes are plane-qualified, at zero.
fn zero_cost() -> CostBasis {
    let rates = BTreeMap::from([(
        lane(),
        busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 0),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
        ]),
    )]);
    CostBasis::resolve_parts(Some(&rates), 0, &BTreeMap::new())
}

struct Fixture {
    gov: Arc<GovState>,
    key: VirtualKey,
    cost: CostBasis,
    served: crate::distribution::rig::native_admin::ServedAdmin,
    day: u64,
    epoch: u64,
    era: u64,
    entry_id: Option<busbar_kernel::cost::EntryId>,
}

impl Fixture {
    async fn new(initial: u64) -> Self {
        crate::dist_root_install::install();
        let library_path = crate::root::test_plugins::application_store_library();
        let module = crate::root::test_plugins::native_image(&library_path).name;
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &library_path,
            crate::root::test_plugins::FIXTURE_PUBLISHER,
        );
        let library = std::fs::read(library_path).expect("the actual store library reads");
        let directory = plugins::scratch("usage-adjustment-range");
        let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
        std::fs::write(directory.join("store.tar.gz"), archive)
            .expect("stage the actual store archive");
        let settings = crate::root::test_plugins::application_store_settings(&directory);
        assert!(
            settings.is_object(),
            "the actual store settings are an object"
        );
        let plugin_config = crate::root::test_plugins::trusted_config(&directory);
        let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
        let mut document = serde_json::json!({
            "providers": {},
            "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
            "auth": { "chain": [], "admin_auth": [operator] },
            "store": { "module": module, "settings": settings },
            "pools": {"rate_card": { (LANE): {"units": {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0}} }},
            "advanced": {  },
        });
        let provider_defs = super::admin_usage_history::complete_usage_fixture(
            &mut document,
            &directory,
            &[(LANE, PROVIDER)],
        );
        // Served on the native admin listener, where the operator credential is judged (a plain
        // `axum::serve` of the admin router has no native admin authority and answers it 401).
        let served = crate::distribution::rig::native_admin::serve(
            crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
                .without_overlay()
                .providers(provider_defs),
        )
        .await;
        let app = served.current();
        let gov = app
            .governance
            .as_ref()
            .expect("the actual Store opened governance")
            .clone();
        let core = gov.core_store().expect("the actual Store remains admitted");
        let key = VirtualKey {
            id: KEY.into(),
            name: DISPLAY_NAME.into(),
            enabled: true,
            ..Default::default()
        };
        core.identity().put_key(&key).await.expect("key");
        let epoch = busbar_kernel::store::now_ms();
        let now = std::time::Duration::from_millis(epoch).as_secs();
        let raw_era = busbar_kernel::rate_apply::era_at(epoch);
        let era = raw_era.effective_from;
        let day = busbar_kernel::governance::metering_bucket(now);
        // The counted units have ONE source: the served posting below, whose pending metering lands
        // on this very row (same key, lane, provider, era and entry). The hand-written row carries
        // the request and the era only, so it exists even when nothing is counted. Seeding the
        // units here as well counted them twice as soon as the background flusher (started by
        // `serve`) landed the served copy, which a slow run did before the read.
        core.ledger()
            .add_metering(&MeteringDelta {
                pricing: None,
                scale: 0,
                key_id: KEY.into(),
                bucket: day,
                model: lane(),
                provider: PROVIDER.into(),
                requests: 1,
                billable_requests: 1,
                key_group_at_use: String::new(),
                pricing_version: raw_era
                    .entry_id
                    .map(|id| id.metering_version())
                    .unwrap_or_default(),
                priced_from_ms: era,
                usage_units: BTreeMap::from([("input".to_string(), i128::from(initial))]),
            })
            .await
            .expect("metering row");
        let seeded = gov.metering_for_async(day).await.expect("seeded metering");

        let cost = zero_cost();
        let _admitted = gov
            .try_admit(&cost, &key, "", now)
            .expect("the actual enforcement book admits the seeded posting");
        gov.record_usage_served_in_era(
            &cost,
            &key,
            "",
            &lane(),
            Some(PROVIDER),
            &BTreeMap::from([(UNIT_INPUT.into(), initial)]),
            now,
            raw_era,
        );
        drop(_admitted);
        // The served units reach the store before any correction or read: flush them here (or wait
        // for the background flusher that may already be carrying them) until the row moves.
        if initial != 0 {
            let mut attempts = 0;
            loop {
                let _ = gov.flush_metering().await;
                let rows = gov.metering_for_async(day).await.expect("served metering");
                if rows != seeded {
                    break;
                }
                attempts += 1;
                assert!(
                    attempts < 200,
                    "the served units never reached the metering row"
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        Self {
            gov,
            key,
            cost,
            served,
            day,
            epoch,
            era,
            entry_id: raw_era.entry_id,
        }
    }

    async fn adjust(&self, change: i64) {
        let delta = BTreeMap::from([(UNIT_INPUT.into(), change)]);
        let lane = lane();
        // A correction aimed at a window an in-flight flush still owns is refused until that flush
        // lands (the store's documented answer); the background flusher may hold it for a moment
        // after the request settles, so the test waits for the window instead of racing the flush.
        let mut attempts = 0;
        loop {
            let answer = self
                .gov
                .adjust_usage_async(
                    &self.cost,
                    &Adjustment {
                        key_id: &self.key.id,
                        pool: "",
                        model: &lane,
                        entry_era: self.era,
                        entry_id: self.entry_id,
                        rate_card_epoch_ms: self.epoch,
                        delta: &delta,
                        now: busbar_kernel::store::now(),
                    },
                )
                .await;
            match answer {
                Err(error)
                    if attempts < 100
                        && format!("{error:?}")
                            .contains("an in-flight flush owns the target window") =>
                {
                    attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                answer => {
                    answer
                        .expect("store accepts exact correction")
                        .expect("valid correction");
                    return;
                }
            }
        }
    }

    async fn read(&self) -> Result<json::Value, reqwest::Error> {
        let address = self.served.addr;
        let result = crate::root::test_plugins::operator_client()
            .get(format!(
                "http://{address}/api/v1/admin/usage?window={}",
                self.day
            ))
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await;
        result.map(|body| json::parse_value(&body).expect("the usage view is JSON"))
    }
}

fn assert_totals(view: &json::Value, count: u64) {
    // A class netted to zero is absent from the served view (D138).
    let count = (count != 0).then_some(count);
    assert_eq!(view["total"]["classes"]["input"]["count"].as_u64(), count);
    assert_eq!(view["total"]["spend_micros"].as_u64(), Some(0));
    assert_eq!(view["by_member"].as_array().unwrap().len(), 1);
    assert_eq!(
        view["by_member"][0]["classes"]["input"]["count"].as_u64(),
        count
    );
    assert_eq!(view["by_key"].as_array().unwrap().len(), 1);
    assert_eq!(
        view["by_key"][0]["classes"]["input"]["count"].as_u64(),
        count
    );
    let json = json::to_value(view).expect("usage wire view");
    assert_eq!(json["total"]["classes"]["input"]["count"].as_u64(), count);
}

#[tokio::test]
async fn cumulative_positive_corrections_reach_u64_max_in_every_admin_total() {
    const CHILD: &str = "BUSBAR_ADMIN_USAGE_RANGE_CHILD";
    const WITNESS: &str = "actual root usage range completed";
    isolated!(CHILD, WITNESS, witness = "usage");

    let fixture = Fixture::new(0).await;
    for change in [i64::MAX, i64::MAX, 1] {
        fixture.adjust(change).await;
    }
    let adjustments = fixture
        .gov
        .usage_adjustments_async(fixture.day)
        .await
        .expect("wide view");
    assert_eq!(adjustments[0].delta[UNIT_INPUT], i128::from(u64::MAX));
    assert_totals(
        &fixture.read().await.expect("full range admin read"),
        u64::MAX,
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn minimum_signed_delta_and_full_unsigned_downward_net_keep_their_magnitudes() {
    const CHILD: &str = "BUSBAR_ADMIN_USAGE_RANGE_CHILD";
    const WITNESS: &str = "actual root usage range completed";
    isolated!(CHILD, WITNESS, witness = "usage");

    let fixture = Fixture::new(u64::MAX).await;
    fixture.adjust(i64::MIN).await;
    assert_eq!(
        fixture
            .gov
            .usage_adjustments_async(fixture.day)
            .await
            .expect("minimum signed view")[0]
            .delta[UNIT_INPUT],
        i128::from(i64::MIN)
    );
    assert_totals(
        &fixture.read().await.expect("minimum signed admin read"),
        i64::MAX as u64,
    );
    fixture.adjust(-i64::MAX).await;
    assert_eq!(
        fixture
            .gov
            .usage_adjustments_async(fixture.day)
            .await
            .expect("unsigned magnitude view")[0]
            .delta[UNIT_INPUT],
        -i128::from(u64::MAX)
    );
    assert_totals(
        &fixture.read().await.expect("fully corrected admin read"),
        0,
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn reversal_changes_the_sign_without_repricing_the_historical_row() {
    const CHILD: &str = "BUSBAR_ADMIN_USAGE_RANGE_CHILD";
    const WITNESS: &str = "actual root usage range completed";
    isolated!(CHILD, WITNESS, witness = "usage");

    let fixture = Fixture::new(1).await;
    fixture.adjust(i64::MAX).await;
    assert_totals(
        &fixture.read().await.expect("upward read"),
        i64::MIN.unsigned_abs(),
    );
    fixture.adjust(i64::MIN).await;
    let adjustments = fixture
        .gov
        .usage_adjustments_async(fixture.day)
        .await
        .expect("reversed view");
    assert_eq!(adjustments[0].era, fixture.era);
    assert_eq!(adjustments[0].delta[UNIT_INPUT], -1);
    assert_totals(&fixture.read().await.expect("reversed read"), 0);
    println!("{WITNESS}");
}
