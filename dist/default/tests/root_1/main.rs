// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Root tests (CI-SLO: the dist/default tests link in one combined binary instead of one per file;
//! each file is its own module, so a test's id is <file>::<test>). The support modules are the crate root's,
//! once in the binary, where every file reaches them as crate::<module>.

#[path = "../common/mod.rs"]
mod common;

#[path = "../e2e_support/mod.rs"]
mod e2e_support;

#[path = "../fixtures/open_body_tls.rs"]
mod open_body_tls;

#[cfg(unix)]
#[path = "../realtime_calls/mod.rs"]
mod realtime_calls;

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

#[path = "../boot_lines_neutrality.rs"]
mod boot_lines_neutrality;

#[path = "../boot_settings_in_force.rs"]
mod boot_settings_in_force;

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

#[path = "../cap_perf_streams_2000.rs"]
mod cap_perf_streams_2000;

#[path = "../cli_config_only.rs"]
mod cli_config_only;

#[path = "../cli_validate.rs"]
mod cli_validate;

#[path = "../config_rollback.rs"]
mod config_rollback;

#[path = "../decisions_catalog.rs"]
mod decisions_catalog;

#[path = "../product/decisions_hooks.rs"]
mod decisions_hooks;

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

#[path = "../e2e_a2a_validate_agrees.rs"]
mod e2e_a2a_validate_agrees;

#[path = "../e2e_admin_groups.rs"]
mod e2e_admin_groups;

#[path = "../e2e_admin_keys.rs"]
mod e2e_admin_keys;

#[path = "../e2e_admin_live_state.rs"]
mod e2e_admin_live_state;

#[path = "../e2e_admin_mutations.rs"]
mod e2e_admin_mutations;

#[path = "../e2e_admin_token_compare.rs"]
mod e2e_admin_token_compare;

#[path = "../e2e_agents_library_reference.rs"]
mod e2e_agents_library_reference;

#[path = "../e2e_apply_keeps_priced_pools.rs"]
mod e2e_apply_keeps_priced_pools;

#[path = "../e2e_audit_and_egress_promised.rs"]
mod e2e_audit_and_egress_promised;

#[path = "../e2e_audit_chain_survives_restart.rs"]
mod e2e_audit_chain_survives_restart;

#[path = "../e2e_boot_refusals_promised.rs"]
mod e2e_boot_refusals_promised;

#[path = "../e2e_budget_refusal.rs"]
mod e2e_budget_refusal;

#[path = "../e2e_caller_connection.rs"]
mod e2e_caller_connection;

#[path = "../e2e_caller_only_protocols.rs"]
mod e2e_caller_only_protocols;

#[path = "../e2e_catalog_scope.rs"]
mod e2e_catalog_scope;

#[path = "../e2e_chat_soak.rs"]
mod e2e_chat_soak;

#[path = "../e2e_checkpoint_settles.rs"]
mod e2e_checkpoint_settles;

#[path = "../e2e_context_length_failover.rs"]
mod e2e_context_length_failover;

#[path = "../e2e_count_tokens.rs"]
mod e2e_count_tokens;

#[path = "../e2e_decisions_beside_pools.rs"]
mod e2e_decisions_beside_pools;

#[path = "../e2e_decisions_models.rs"]
mod e2e_decisions_models;

#[path = "../e2e_default_models.rs"]
mod e2e_default_models;

#[path = "../e2e_generic_units_widgets.rs"]
mod e2e_generic_units_widgets;

#[path = "../e2e_getting_started_try.rs"]
mod e2e_getting_started_try;

#[path = "../e2e_harness_caller.rs"]
mod e2e_harness_caller;

#[path = "../e2e_health_after_apply.rs"]
mod e2e_health_after_apply;

#[path = "../e2e_hook_child.rs"]
mod e2e_hook_child;

#[path = "../e2e_hook_refusal_before_money.rs"]
mod e2e_hook_refusal_before_money;

#[path = "../e2e_hooks_section_and_entry_add.rs"]
mod e2e_hooks_section_and_entry_add;

#[path = "../e2e_http2_reset_credit.rs"]
mod e2e_http2_reset_credit;

#[path = "../e2e_http_delivery.rs"]
mod e2e_http_delivery;

#[path = "../e2e_idle_connection_memory.rs"]
mod e2e_idle_connection_memory;

#[path = "../e2e_issuer_always_on.rs"]
mod e2e_issuer_always_on;

#[path = "../e2e_issuer_metadata.rs"]
mod e2e_issuer_metadata;

#[path = "../e2e_keepalive_latency.rs"]
mod e2e_keepalive_latency;

#[path = "../e2e_library_credential_docs.rs"]
mod e2e_library_credential_docs;

#[path = "../e2e_live_dialects.rs"]
mod e2e_live_dialects;

#[path = "../e2e_llm_usage_priced.rs"]
mod e2e_llm_usage_priced;

#[path = "../e2e_load_smoke.rs"]
mod e2e_load_smoke;

#[path = "../e2e_max_requests.rs"]
mod e2e_max_requests;

#[path = "../e2e_max_requests_carry.rs"]
mod e2e_max_requests_carry;

#[path = "../e2e_mcp_audience.rs"]
mod e2e_mcp_audience;

#[path = "../e2e_mcp_grant.rs"]
mod e2e_mcp_grant;

#[path = "../e2e_mcp_tool_drift.rs"]
mod e2e_mcp_tool_drift;

#[path = "../e2e_mcp_upstream_auth.rs"]
mod e2e_mcp_upstream_auth;

#[path = "../e2e_money_promised.rs"]
mod e2e_money_promised;

#[path = "../e2e_native_units_priced.rs"]
mod e2e_native_units_priced;

#[path = "../e2e_no_store.rs"]
mod e2e_no_store;

#[path = "../e2e_oauth_as.rs"]
mod e2e_oauth_as;

#[path = "../e2e_oauth_refresh_ahead.rs"]
mod e2e_oauth_refresh_ahead;

#[path = "../e2e_one_library_five_planes.rs"]
mod e2e_one_library_five_planes;

#[path = "../e2e_open_body_hmac.rs"]
mod e2e_open_body_hmac;

#[path = "../e2e_plane_facts_wire.rs"]
mod e2e_plane_facts_wire;

#[path = "../e2e_plugin_signature.rs"]
mod e2e_plugin_signature;

#[path = "../e2e_provider_plaintext_loopback.rs"]
mod e2e_provider_plaintext_loopback;

#[path = "../e2e_push_delivery.rs"]
mod e2e_push_delivery;

#[path = "../e2e_rate_card_required_class.rs"]
mod e2e_rate_card_required_class;

#[path = "../e2e_realtime_client_secret.rs"]
mod e2e_realtime_client_secret;

#[path = "../e2e_realtime_media.rs"]
mod e2e_realtime_media;

#[path = "../e2e_realtime_session.rs"]
mod e2e_realtime_session;

#[path = "../e2e_realtime_ticket.rs"]
mod e2e_realtime_ticket;

#[path = "../e2e_records_attributes.rs"]
mod e2e_records_attributes;

#[path = "../e2e_residual_envelope_cross_plane.rs"]
mod e2e_residual_envelope_cross_plane;

#[path = "../e2e_route_headers.rs"]
mod e2e_route_headers;

#[path = "../e2e_session_drain.rs"]
mod e2e_session_drain;

#[path = "../e2e_session_ends_with_its_key.rs"]
mod e2e_session_ends_with_its_key;

#[path = "../e2e_signed_webhook.rs"]
mod e2e_signed_webhook;

#[path = "../e2e_streams_own_words.rs"]
mod e2e_streams_own_words;

#[path = "../e2e_tools_implicit_upstream.rs"]
mod e2e_tools_implicit_upstream;

#[path = "../e2e_tools_library_reference.rs"]
mod e2e_tools_library_reference;

#[path = "../e2e_trust_after_reload.rs"]
mod e2e_trust_after_reload;

#[path = "../e2e_trust_reload_refused.rs"]
mod e2e_trust_reload_refused;

#[path = "../e2e_unauthenticated.rs"]
mod e2e_unauthenticated;

#[path = "../e2e_unknown_grant_403.rs"]
mod e2e_unknown_grant_403;

#[path = "../e2e_unverified_dialect.rs"]
mod e2e_unverified_dialect;

#[path = "../e2e_validate_upstream_secrets.rs"]
mod e2e_validate_upstream_secrets;

#[path = "../e2e_webrequest_hook_serves.rs"]
mod e2e_webrequest_hook_serves;

#[path = "../e2e_websocket_upgrade.rs"]
mod e2e_websocket_upgrade;

#[path = "../e2e_x_api_key_caller.rs"]
mod e2e_x_api_key_caller;

#[path = "../e2e_xdialect.rs"]
mod e2e_xdialect;

#[path = "../export_env_secrets.rs"]
mod export_env_secrets;

#[path = "../export_images.rs"]
mod export_images;

#[path = "../export_metrics.rs"]
mod export_metrics;

#[path = "../grant_names.rs"]
mod grant_names;

#[path = "../health_probe_one_per_member.rs"]
mod health_probe_one_per_member;

#[path = "../inbound_concurrency_shed.rs"]
mod inbound_concurrency_shed;

#[path = "../install_sh.rs"]
mod install_sh;

#[path = "../interpolated_credential_reference.rs"]
mod interpolated_credential_reference;

#[path = "../issuer_always_on.rs"]
mod issuer_always_on;

#[path = "../issuer_path_reserved.rs"]
mod issuer_path_reserved;

#[path = "../jwt_bearer_key_file_1_5_5.rs"]
mod jwt_bearer_key_file_1_5_5;

#[path = "../law7_direct_model_route.rs"]
mod law7_direct_model_route;

#[path = "../law7_unconfigured_planes.rs"]
mod law7_unconfigured_planes;

#[path = "../logs_are_written_to_stderr.rs"]
mod logs_are_written_to_stderr;

#[path = "../mcp_open_front_door.rs"]
mod mcp_open_front_door;

#[path = "../mcp_stdio_serve.rs"]
mod mcp_stdio_serve;

#[path = "../metrics_scrape.rs"]
mod metrics_scrape;

#[path = "../mig_155_shapes.rs"]
mod mig_155_shapes;

#[path = "../no_data_dir_neutrality.rs"]
mod no_data_dir_neutrality;

#[path = "../no_state_persist.rs"]
mod no_state_persist;

#[path = "../one_path.rs"]
mod one_path;

#[path = "../passthrough_refused_outside_catalog_planes.rs"]
mod passthrough_refused_outside_catalog_planes;

#[path = "../plane_credential.rs"]
mod plane_credential;

#[path = "../plugin_matrix.rs"]
mod plugin_matrix;

#[path = "../provider_key_never_surfaces.rs"]
mod provider_key_never_surfaces;

#[path = "../public_url_two_boots.rs"]
mod public_url_two_boots;

#[path = "../qa_mcp_integrity.rs"]
mod qa_mcp_integrity;

#[path = "../release_graph_has_no_rcgen.rs"]
mod release_graph_has_no_rcgen;

#[path = "../retired_env_single_source.rs"]
mod retired_env_single_source;

#[path = "../role_binding_plane_scope.rs"]
mod role_binding_plane_scope;

#[path = "../root_listeners_are_the_connectors.rs"]
mod root_listeners_are_the_connectors;

#[path = "../secret_env_reference.rs"]
mod secret_env_reference;

#[path = "../secret_source_scan.rs"]
mod secret_source_scan;

#[path = "../server_timing_excludes_upstream.rs"]
mod server_timing_excludes_upstream;

#[path = "../shipped_docker_config_boots.rs"]
mod shipped_docker_config_boots;

#[path = "../shipped_sample_config_serves_the_operator.rs"]
mod shipped_sample_config_serves_the_operator;

#[path = "../signed_route_bound.rs"]
mod signed_route_bound;

#[path = "../sigv4_both_ways.rs"]
mod sigv4_both_ways;

#[path = "../source_classifier.rs"]
mod source_classifier;

#[path = "../store_boots_through_min3.rs"]
mod store_boots_through_min3;

#[path = "../system_hammer_pgo_configs.rs"]
mod system_hammer_pgo_configs;

#[path = "../thread_per_core_serves.rs"]
mod thread_per_core_serves;

#[path = "../tracing_init_once.rs"]
mod tracing_init_once;

#[path = "../trust_book_boot.rs"]
mod trust_book_boot;

#[path = "../upgrade_1_5_5_rewritten_fixtures.rs"]
mod upgrade_1_5_5_rewritten_fixtures;

#[path = "../upgrade_corpus.rs"]
mod upgrade_corpus;

#[path = "../upgrade_former_exporters_1_5_5.rs"]
mod upgrade_former_exporters_1_5_5;

#[path = "../upgrade_providers_env_1_5_5.rs"]
mod upgrade_providers_env_1_5_5;
