// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-BOOT-ORDER (ABI-MIN3-INTERFACE §14): A store whose password references a secret that references a second
//! secret: open order second, first, store, rest; a cycle is CONFIG.
//!
//! The boot (busbar root::min3_boot `prepare_bootstrap`) plans its opens with `Registry::boot_plan_with_core` over
//! the configured instances and walks that plan in order (root boot/walk.rs, its order unit-tested in busbar
//! root::tests::boot_walk). The dependency edges are what the kernel's config binder finds at each image's declared
//! secret positions, so this arm plans over a registry bound by the kernel's own `Binder` (not the suite
//! harness's `MemBinder`, which records no reference), with real images: the probe secret (`/password`) and the
//! inline store (`/secret`).

use std::sync::Arc;

use busbar_contract::secret_ref::Sugars;
use busbar_kernel::plugin_config::Binder;
use busbar_plugin_loader::admit::admit_linked;
use busbar_plugin_loader::host_fns::HOST;
use busbar_plugin_loader::instance::{
    BootPhase, Ceilings, ImagesBuilder, InstanceSpec, OpenError, OpenPurpose, Registry,
};
use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::host_side::caller::InstanceLimits;
use busbar_plugin_sdk::types::KindCode;

use crate::{min3_second as probe, min3_store as store};

const STORE: &str = "fixture-store-inline";

fn registry() -> Registry {
    let process = crate::process_resources();
    let mut images = ImagesBuilder::new(&HOST, Arc::clone(process.slots()), Ceilings::DEFAULT);
    images
        .admit(admit_linked(&probe::probe::PLUGIN).expect("the probe image"))
        .expect("the probe image is described");
    images
        .admit(admit_linked(&store::inline::PLUGIN).expect("the store image"))
        .expect("the store image is described");
    Registry::new(
        images.finish(),
        Arc::new(Binder::new(Arc::new(Sugars::default()), Vec::new())),
        Arc::clone(process.ids()),
    )
}

fn spec<'a>(identity: &'a str, name: &'a str, config: &'a [u8]) -> InstanceSpec<'a> {
    InstanceSpec {
        purpose: OpenPurpose::Canonical,
        store_migration: None,
        identity,
        name,
        config_json: config,
        limits: InstanceLimits::default(),
        public_url: None,
        caller_upstreams: &[],
        token_exchange_upstreams: &[],
        route_auth: None,
        expected_units: None,
        private_reach: &[],
    }
}

#[test]
fn secrets_open_before_their_store() {
    let registry = registry();
    // Configured in an order that is not the open order: first, the store, rest, second.
    let instances = [
        (
            KindCode::Secret,
            spec(
                probe::PROBE,
                "first",
                br#"{"tag":"bo-first","password":{"module":"second","settings":{"name":"db"}}}"#,
            ),
        ),
        (
            KindCode::Store,
            spec(
                STORE,
                "store",
                br#"{"id":"bo-store","secret":{"module":"first","settings":{"name":"db"}}}"#,
            ),
        ),
        (
            KindCode::Secret,
            spec(probe::PROBE, "rest", br#"{"tag":"bo-rest"}"#),
        ),
        (
            KindCode::Secret,
            spec(probe::PROBE, "second", br#"{"tag":"bo-second"}"#),
        ),
    ];
    let plan = registry
        .boot_plan(&instances, &Sugars::default())
        .unwrap_or_else(|e| panic!("the chain plans: {e:?}"));
    assert_eq!(
        plan.steps,
        [
            (3, BootPhase::StoreSecrets),
            (0, BootPhase::StoreSecrets),
            (1, BootPhase::Store),
            (2, BootPhase::Rest),
        ],
        "second, then first, then the store, then the rest"
    );

    // first -> second -> first: the plan refuses CONFIG, before any instance opens.
    let cycle = [
        (
            KindCode::Secret,
            spec(
                probe::PROBE,
                "first",
                br#"{"tag":"bo-cycle-first","password":{"module":"second","settings":{"name":"db"}}}"#,
            ),
        ),
        (
            KindCode::Store,
            spec(
                STORE,
                "store",
                br#"{"id":"bo-cycle-store","secret":{"module":"first","settings":{"name":"db"}}}"#,
            ),
        ),
        (
            KindCode::Secret,
            spec(
                probe::PROBE,
                "second",
                br#"{"tag":"bo-cycle-second","password":{"module":"first","settings":{"name":"db"}}}"#,
            ),
        ),
    ];
    match registry.boot_plan(&cycle, &Sugars::default()) {
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(code, R_CONFIG);
            assert!(text.contains("reference each other"), "{text}");
        }
        Err(other) => panic!("a reference cycle refuses CONFIG: {other:?}"),
        Ok(plan) => panic!("a reference cycle planned: {:?}", plan.steps),
    }
    for tag in [
        "bo-first",
        "bo-second",
        "bo-rest",
        "bo-cycle-first",
        "bo-cycle-second",
    ] {
        assert!(probe::inputs(tag).is_empty(), "planning opened {tag}");
    }
    assert_eq!(
        store::counts("bo-store").built,
        0,
        "planning opened the store"
    );
}
