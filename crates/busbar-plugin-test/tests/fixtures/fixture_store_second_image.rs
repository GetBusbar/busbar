// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The fixture store body (`fixture_store.rs`) under a second, distinct identity: a test that needs a store plugin
//! other than the configured one (an upload, a rollback target beside the anchor) stages this image
//! (`BUSBAR_TEST_FIXTURE_STORE_SECOND_CDYLIB`, built by `busbar-ci-checks test-libs`). Never a row of dist/default; never in a
//! release build.

#![forbid(unsafe_code)]

mod fixture_store;

busbar_plugin_sdk::plugin!(Store, fixture_store::FixtureStore, former_names: "durable-fixture-second", name: "fixture-store-second");
busbar_plugin_sdk::export!(PLUGIN);
