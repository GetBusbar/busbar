// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH, freeze bar 3 (designer 1A-switch, BAR13): after the flip a bucket's spend is the
//! frozen shared base PLUS every node's usage rows PLUS every correction row, read as one total by
//! THE ONE READER (`batch::bucket_totals`). The kernel test (`admin_usage_cold_tests`) calls the
//! governance functions; this one asks the REAL admin route, `GET /api/v1/admin/groups/{name}/usage`,
//! on the served native admin listener, over the Store boot admitted.

use crate::root::test_plugins as plugins;
use busbar_kernel::governance::persistence::node_cells::{
    family_index_put, family_put, Counter, UsageCell, NODE_USAGE,
};
use busbar_kernel::persistence::import_target::r0::{Access, Commit, Outcome};
use std::collections::BTreeMap;
use std::sync::Arc;

/// `off_path/governance/correction_rows.rs` `NODE_CORRECTION` (crate-private there): the family a
/// cold correction writes its signed rows to.
const NODE_CORRECTION: busbar_contract::persistence::NamespaceId =
    busbar_contract::persistence::NamespaceId(*b"busbar.nodecor1\0");

const GROUP: &str = "acme";

/// `rows` (family, node, signed total) on the request counter of `bucket` at `window`, committed
/// blind beside each family's partition index, as the money writer and a cold correction commit.
async fn commit_rows(
    core: &Arc<busbar_kernel::persistence::facade::CoreStore>,
    bucket: &str,
    window: u64,
    rows: &[(busbar_contract::persistence::NamespaceId, u64, i128)],
) {
    let requests = UsageCell {
        bucket: bucket.to_owned(),
        window,
        lane: String::new(),
        counter: Counter::Requests,
        era: String::new(),
    };
    let mut mutations = Vec::new();
    for (family, node, total) in rows {
        mutations.push(family_put(*family, &requests, *node, *total).expect("a node row"));
        mutations.push(family_index_put(*family, window).expect("its partition index"));
    }
    let mut commit = Commit::default();
    for mutation in mutations {
        let busbar_contract::persistence::Mutation::Put { address, value } = mutation else {
            panic!("node rows are puts");
        };
        if commit.put.iter().any(|(held, _)| *held == address) {
            continue;
        }
        commit.put.push((
            address,
            busbar_contract::secure::SecureVec::from(
                value.expose(&busbar_kernel::seal::lend()).clone(),
            ),
        ));
    }
    assert_eq!(
        Access::new(Arc::clone(core))
            .commit(commit)
            .await
            .expect("the node rows commit"),
        Outcome::Applied
    );
}

#[tokio::test(flavor = "current_thread")]
async fn the_admin_group_usage_route_answers_the_frozen_base_plus_every_node_s_rows_and_a_correction(
) {
    const CHILD: &str = "BUSBAR_ADMIN_USAGE_COLD_ROUTE_CHILD";
    const WITNESS: &str = "admin usage cold route assertions completed";
    isolated!(CHILD, WITNESS, witness = "usage");
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "admin-usage-cold-route-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    let operator_token = directory.join("operator-token");
    let signing_key = directory.join("signing-key");
    std::fs::write(&operator_token, "admintok").unwrap();
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = serde_json::json!({
        "providers": {},
        "pools": {"rate_card": BTreeMap::from([("m", super::admin_usage_history::token_entry(10_000, 10_000, 0, 10_000))])},
        "groups": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": {"file": signing_key} },
        "identity-providers": {},
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    document["identity-providers"][operator] = serde_json::json!({"module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) }});
    let provider_defs = super::admin_usage_history::complete_usage_fixture(
        &mut document,
        &directory,
        &[("m", "usage-store-fixture")],
    );
    // A lifetime window: the read cannot cross a window edge while the test runs.
    document["groups"] =
        serde_json::json!({ (GROUP): { "limits": [{ "requests": 100, "per": "total" }] } });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .without_overlay()
        .providers(provider_defs),
    )
    .await;
    let bucket = app
        .cost
        .group_named(GROUP)
        .expect("the served group")
        .buckets
        .first()
        .expect("its lifetime bucket")
        .bucket_id
        .clone();
    let window = busbar_kernel::governance::budget_window("total", busbar_kernel::store::now());
    let core = prepared.core();
    // The frozen shared base (what the old path wrote before the flip): 10 requests.
    core.ledger()
        .put_usage(
            &bucket,
            window,
            &busbar_contract::records::UsageLedger {
                requests: 10,
                ..Default::default()
            },
        )
        .await
        .expect("the frozen base");
    // After the flip: node 1 commits 3, node 2 commits 4, a cold correction (node 3) takes 2 away.
    commit_rows(
        &core,
        &bucket,
        window,
        &[
            (NODE_USAGE, 1, 3),
            (NODE_USAGE, 2, 4),
            (NODE_CORRECTION, 3, -2),
        ],
    )
    .await;
    let (addr, server, _kept) = prepared.serve(app).await.into_parts();

    let response = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/admin/groups/{GROUP}/usage"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "group usage answered: {body}");
    let view: serde_json::Value = serde_json::from_str(&body).expect("a JSON answer");
    assert_eq!(
        view["buckets"][0]["requests"].as_u64(),
        Some(10 + 3 + 4 - 2),
        "the route answers the one reader's total (base + both nodes + the correction), never \
         the frozen base alone: {body}"
    );
    server.abort();
    println!("{WITNESS}");
}
