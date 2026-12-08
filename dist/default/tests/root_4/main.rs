// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Root tests, group 4 of 4 (CI-SLO: the dist/default tests link in 4 binaries, not one per file;
//! each file is its own module, so a test's id is <file>::<test>). The support modules are the crate root's,
//! once per binary, where every file reached them as crate::<module>.

#[path = "../common/mod.rs"]
mod common;

#[path = "../e2e_support/mod.rs"]
mod e2e_support;

#[cfg(unix)]
#[path = "../witness_support/mod.rs"]
mod witness_support;

#[path = "../native_dial_outbound.rs"]
mod native_dial_outbound;

#[path = "../native_dial_pin_burst.rs"]
mod native_dial_pin_burst;

#[path = "../native_dial_seal.rs"]
mod native_dial_seal;

#[path = "../native_dial_through_the_linked_http_image.rs"]
mod native_dial_through_the_linked_http_image;

#[path = "../native_egress_guard.rs"]
mod native_egress_guard;

#[path = "../native_open_body_h2.rs"]
mod native_open_body_h2;

#[path = "../native_registration_tls.rs"]
mod native_registration_tls;

#[path = "../net_guard_one_judge.rs"]
mod net_guard_one_judge;

#[path = "../no_data_dir_neutrality.rs"]
mod no_data_dir_neutrality;

#[path = "../no_state_persist.rs"]
mod no_state_persist;

#[path = "../oidc_private_address.rs"]
mod oidc_private_address;

#[path = "../one_path.rs"]
mod one_path;

#[path = "../passthrough_refused_outside_catalog_planes.rs"]
mod passthrough_refused_outside_catalog_planes;

#[path = "../plane_credential.rs"]
mod plane_credential;

#[path = "../plugin_matrix.rs"]
mod plugin_matrix;

#[path = "../plugins_fetch_download.rs"]
mod plugins_fetch_download;

#[path = "../provider_key_never_surfaces.rs"]
mod provider_key_never_surfaces;

#[path = "../public_url_two_boots.rs"]
mod public_url_two_boots;

#[path = "../qa_mcp_integrity.rs"]
mod qa_mcp_integrity;

#[path = "../rate_conversion_agreement.rs"]
mod rate_conversion_agreement;

#[path = "../release_graph_has_no_rcgen.rs"]
mod release_graph_has_no_rcgen;

#[path = "../retired_env_single_source.rs"]
mod retired_env_single_source;

#[path = "../role_binding_plane_scope.rs"]
mod role_binding_plane_scope;

#[path = "../root_dispatcher_boot.rs"]
mod root_dispatcher_boot;

#[path = "../root_listeners_are_the_connectors.rs"]
mod root_listeners_are_the_connectors;

#[path = "../route_credential_header_unread.rs"]
mod route_credential_header_unread;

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

#[path = "../witness_member_sets.rs"]
mod witness_member_sets;
