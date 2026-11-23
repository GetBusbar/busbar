// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_contract::json::JsonValueTrait as _;

use busbar_kernel::admin_verbs::{
    connect_reply, AdminReply, AdminReqCtx, PlaneTrust, PlaneVerbError,
};
use busbar_kernel::plane_driver::EngineHost;
use std::collections::BTreeMap;
use std::sync::Arc;

/// A view `serde_json` cannot render: JSON object keys are strings, so a map keyed by a pair is
/// a serialization error rather than a type error -- exactly the shape of mistake a plane's own
/// view struct can acquire without the compiler saying a word.
#[derive(serde::Serialize)]
struct UnrenderableView {
    per_endpoint: BTreeMap<(String, String), u64>,
}

struct NanPlane;

impl PlaneTrust for NanPlane {
    const PLANE: &'static str = "fixture";
    type Subject = ();
    type View = UnrenderableView;

    fn resolve(_host: &Arc<dyn EngineHost>, _name: &str) -> Result<(), PlaneVerbError> {
        Ok(())
    }

    async fn look(
        _subject: (),
        _host: Arc<dyn EngineHost>,
        _name: String,
    ) -> Result<UnrenderableView, PlaneVerbError> {
        Ok(UnrenderableView {
            per_endpoint: BTreeMap::from([(("a".to_string(), "b".to_string()), 1)]),
        })
    }
}

#[tokio::test]
async fn a_view_that_will_not_serialize_is_not_answered_as_applied() {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("admin-view-serialization");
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
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": { "module": module, "settings": settings },
            "advanced": {  },
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (app, rotate, limits) = crate::root::real_store::build_app(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
    )
    .await
    .expect("the actual product builds the swap deployment");
    limits.stage_boot();
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                app.governance
                    .as_ref()
                    .expect("the application has its configured Store")
                    .core_store_handle()
                    .expect("the actual Store exposes its rate-card calls"),
                busbar_kernel::door::op_id().counter(),
            )
            .expect("the native rate-card Store binds");
    };
    crate::root::kernel::ROOT_RATE_CARD
        .boot_in_store(None)
        .await
        .expect("the configured Store boots its rate-card history");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let app = Arc::new(app);
    let host: Arc<dyn EngineHost> = busbar_kernel::plane_driver::engine_host(&app);
    let ctx = AdminReqCtx {
        host,
        name: "anything".to_string(),
        body: axum::body::Bytes::new(),
        headers: {
            use axum::extract::FromRequestParts;
            let (mut parts, ()) = axum::http::Request::new(()).into_parts();
            busbar_kernel::inbound::http_projection::AdminHeaders::from_request_parts(
                &mut parts,
                &(),
            )
            .await
            .unwrap()
        },
        principal: None,
        consumed: None,
        query: None,
        trust_authority: None,
    };
    let reply = connect_reply::<NanPlane>(ctx).await;
    assert!(
        matches!(reply, AdminReply::Rejected(PlaneVerbError::Internal(_))),
        "a view that will not serialize is an internal rejection, never an empty success"
    );
}
