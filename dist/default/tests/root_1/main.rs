// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Root tests, group 1 of 4 (CI-SLO: the dist/default tests link in 4 binaries, not one per file;
//! each file is its own module, so a test's id is <file>::<test>). The support modules are the crate root's,
//! once per binary, where every file reached them as crate::<module>.

#[path = "../common/mod.rs"]
mod common;

#[path = "../e2e_support/mod.rs"]
mod e2e_support;

#[path = "../a2a_and_streaming_with_public_url_boot_whole.rs"]
mod a2a_and_streaming_with_public_url_boot_whole;

#[path = "../a2a_passthrough_refused_at_boot.rs"]
mod a2a_passthrough_refused_at_boot;

#[path = "../a_1_5_5_byok_recipe_upgrades_boots_and_relays.rs"]
mod a_1_5_5_byok_recipe_upgrades_boots_and_relays;

#[path = "../a_1_5_5_plugin_is_refused_at_boot.rs"]
mod a_1_5_5_plugin_is_refused_at_boot;

#[path = "../a_1_5_5_provider_url_userinfo_presents_basic.rs"]
mod a_1_5_5_provider_url_userinfo_presents_basic;

#[path = "../a_1_5_5_providers_only_config_keeps_serving.rs"]
mod a_1_5_5_providers_only_config_keeps_serving;

#[path = "../a_1_5_5_root_models_upgrade_is_written.rs"]
mod a_1_5_5_root_models_upgrade_is_written;

#[path = "../abi_crossings.rs"]
mod abi_crossings;

#[path = "../admin_boot_refusals.rs"]
mod admin_boot_refusals;

#[path = "../admin_bound_before_healthz.rs"]
mod admin_bound_before_healthz;

#[path = "../admin_live_streams.rs"]
mod admin_live_streams;

#[path = "../admin_mtls_refuses_certless_client.rs"]
mod admin_mtls_refuses_certless_client;

#[path = "../anonymous_profile.rs"]
mod anonymous_profile;

#[path = "../apply_serves_the_new_providers_and_pools.rs"]
mod apply_serves_the_new_providers_and_pools;

#[path = "../bedrock_bearer_keys_chain.rs"]
mod bedrock_bearer_keys_chain;

#[path = "../benchmark_configuration_boots.rs"]
mod benchmark_configuration_boots;

#[path = "../bind_refusal_audited.rs"]
mod bind_refusal_audited;

#[path = "../blank_secret_refused.rs"]
mod blank_secret_refused;

#[path = "../body_chunk_bounds.rs"]
mod body_chunk_bounds;

#[path = "../boot_lines_neutrality.rs"]
mod boot_lines_neutrality;

#[path = "../boot_semantic_pass_once.rs"]
mod boot_semantic_pass_once;

#[path = "../boot_tls_refusal_once.rs"]
mod boot_tls_refusal_once;

#[path = "../boot_warnings_once.rs"]
mod boot_warnings_once;

#[path = "../c_a2a_push_url_set_time.rs"]
mod c_a2a_push_url_set_time;

#[path = "../c_absent_store_boots_ephemeral.rs"]
mod c_absent_store_boots_ephemeral;

#[path = "../c_alias_module_words_boot.rs"]
mod c_alias_module_words_boot;

#[path = "../c_mcp_argguard_destinations.rs"]
mod c_mcp_argguard_destinations;

#[path = "../cimd_fetch.rs"]
mod cimd_fetch;

#[path = "../cli_config_only.rs"]
mod cli_config_only;

#[path = "../cli_validate.rs"]
mod cli_validate;

#[path = "../composition_root_names_no_linked_plugin.rs"]
mod composition_root_names_no_linked_plugin;

#[path = "../config_rollback.rs"]
mod config_rollback;

#[path = "../decisions_catalog.rs"]
mod decisions_catalog;

#[path = "../decisions_served.rs"]
mod decisions_served;

#[path = "../default_distribution_serves_from_min3_images.rs"]
mod default_distribution_serves_from_min3_images;

#[path = "../docs_examples.rs"]
mod docs_examples;

#[path = "../e2e_1_5_5_fee_migrates.rs"]
mod e2e_1_5_5_fee_migrates;

#[path = "../e2e_a2a_ag_ui.rs"]
mod e2e_a2a_ag_ui;

#[path = "../e2e_a2a_agent_route.rs"]
mod e2e_a2a_agent_route;

#[path = "../e2e_a2a_bind_auth.rs"]
mod e2e_a2a_bind_auth;

#[path = "../e2e_a2a_card.rs"]
mod e2e_a2a_card;

#[path = "../e2e_a2a_card_trust.rs"]
mod e2e_a2a_card_trust;

#[path = "../e2e_a2a_connect.rs"]
mod e2e_a2a_connect;

#[path = "../e2e_a2a_gate.rs"]
mod e2e_a2a_gate;

#[path = "../e2e_a2a_grpc_tls.rs"]
mod e2e_a2a_grpc_tls;

#[path = "../e2e_a2a_grpc_trailers.rs"]
mod e2e_a2a_grpc_trailers;

#[path = "../e2e_a2a_served.rs"]
mod e2e_a2a_served;
