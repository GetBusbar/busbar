// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Root tests, group 2 of 4 (CI-SLO: the dist/default tests link in 4 binaries, not one per file;
//! each file is its own module, so a test's id is <file>::<test>). The support modules are the crate root's,
//! once per binary, where every file reached them as crate::<module>.

#[path = "../common/mod.rs"]
mod common;

#[path = "../e2e_support/mod.rs"]
mod e2e_support;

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

#[path = "../e2e_issuer_always_on.rs"]
mod e2e_issuer_always_on;

#[path = "../e2e_issuer_metadata.rs"]
mod e2e_issuer_metadata;

#[path = "../e2e_library_credential_docs.rs"]
mod e2e_library_credential_docs;

#[path = "../e2e_live_dialects.rs"]
mod e2e_live_dialects;

#[path = "../e2e_llm_usage_priced.rs"]
mod e2e_llm_usage_priced;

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
