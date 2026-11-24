// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;
use std::sync::{Arc, Mutex};

use crate::root::test_plugins as plugins;

use busbar_kernel::rate_apply::{PreparedRates, RateApply, RateCommit, RawRates};

// The deployment states its fee under `pools.fees`: the llm plane's own fee. The root card's flat
// figure is the absent fee, 0, so the plane's fee is what a committed apply raises.
fn llm_per_request(rates: &RawRates<'_>) -> i64 {
    rates
        .plane_fees
        .get("llm")
        .map_or(0, |fees| fees.per_request)
}

struct Recorder(Arc<Mutex<Vec<i64>>>);

struct PendingRate {
    seen: Arc<Mutex<Vec<i64>>>,
    flat_minor: i64,
}

impl PreparedRates for PendingRate {
    fn confirm_activation(
        self: Box<Self>,
    ) -> busbar_kernel::rate_apply::RateFuture<'static, Result<Box<dyn RateCommit>, String>> {
        Box::pin(async move { Ok(self as Box<dyn RateCommit>) })
    }
}

impl RateCommit for PendingRate {
    fn commit(self: Box<Self>) {
        self.seen.lock().unwrap().push(self.flat_minor);
    }
}

impl RateApply for Recorder {
    fn prepare<'a>(
        &'a self,
        _: &'a busbar_kernel::config::rate_card::RateCardFields,
        rates: &'a RawRates<'_>,
        _: &'a str,
    ) -> busbar_kernel::rate_apply::RateFuture<'a, Result<Box<dyn PreparedRates>, String>> {
        let pending = PendingRate {
            seen: self.0.clone(),
            flat_minor: llm_per_request(rates),
        };
        Box::pin(async move { Ok(Box::new(pending) as Box<dyn PreparedRates>) })
    }

    fn rates_applied(&self, rates: &RawRates<'_>) {
        self.0.lock().unwrap().push(llm_per_request(rates));
    }
}

async fn build(
    per_request_fee: i64,
) -> (
    busbar_kernel::state::App,
    Option<busbar_kernel::GovCredentialRotation>,
    busbar_kernel::InstalledLimits,
) {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "rates-commit-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    // 1.6.0 always needs an admin credential: bind the linked operator before the read.
    crate::root::test_plugins::bind_operator();
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "pools": { "fees": { "per_request": per_request_fee } },
            "auth": { "chain": [] },
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;

    crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        std::collections::HashSet::new(),
        std::collections::HashSet::new(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the app builds")
}

#[tokio::test]
async fn an_apply_that_never_commits_raises_no_rates_and_one_that_commits_raises_them_once() {
    const CHILD: &str = "BUSBAR_RATE_APPLY_COMMIT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let module = module_path!()
            .split_once("::")
            .expect("a mounted test module")
            .1;
        let test = format!(
            "{module}::an_apply_that_never_commits_raises_no_rates_and_one_that_commits_raises_them_once"
        );
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([test.as_str(), "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .expect("the rate-holder assertion runs in its own product process");
        if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&String::from_utf8_lossy(
            &output.stdout,
        )) {
            return;
        }
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains(&test),
            "isolated rate-holder assertion failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }
    crate::dist_root_install::install();
    let recorder: &'static Recorder =
        Box::leak(Box::new(Recorder(Arc::new(Mutex::new(Vec::new())))));
    busbar_kernel::preflight::publish_root_rows(busbar_kernel::preflight::RootInstall {
        rate_apply: Some(recorder),
        ..busbar_kernel::preflight::root_rows()
    });

    let (_app, _rotate, limits) = build(424_242).await;
    drop(limits);
    assert_eq!(
        *recorder.0.lock().unwrap(),
        Vec::<i64>::new(),
        "an apply that never committed entered the dated history and the journal"
    );

    let (_app, _rotate, limits) = build(515_151).await;
    assert_eq!(
        *recorder.0.lock().unwrap(),
        Vec::<i64>::new(),
        "the build alone raised the seam before the transaction committed"
    );
    limits
        .keep()
        .await
        .expect("the committed apply activates its rates");
    assert_eq!(
        *recorder.0.lock().unwrap(),
        vec![515_151],
        "the committed apply's rates, heard once, at the commit"
    );
}
