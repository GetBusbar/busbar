// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The fixture store (`fixture_store.rs`) as a dropped-in cdylib: the neutral durable `kind: store` image the engine's
//! durability, admin and boot tests configure as their Store (`BUSBAR_TEST_FIXTURE_STORE_CDYLIB`, built by
//! `busbar-ci-checks test-libs`). Never a row of dist/default; never in a release build.

#![forbid(unsafe_code)]

mod fixture_store;

busbar_plugin_sdk::plugin!(Store, fixture_store::FixtureStore, former_names: "durable-fixture", name: "fixture-store");
busbar_plugin_sdk::export!(PLUGIN);
